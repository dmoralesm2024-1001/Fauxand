from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from sqlalchemy import select, func
from app.core.config import settings
from app.core.redis import init_redis, close_redis
from app.core.database import engine, Base, AsyncSessionLocal
from app.api.v1.endpoints import router
from app.api.v1.auth import router as auth_router
from app.api.v1.settings import router as settings_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup — crear tablas y añadir columnas nuevas si no existen
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # Migraciones seguras: columnas adicionales
        _text = __import__('sqlalchemy', fromlist=['text']).text
        await conn.execute(_text(
            "ALTER TABLE email_analyses ADD COLUMN IF NOT EXISTS spelling_analysis jsonb"
        ))
        await conn.execute(_text(
            "ALTER TABLE email_analyses ADD COLUMN IF NOT EXISTS manual_iocs jsonb"
        ))
        await conn.execute(_text(
            "ALTER TABLE api_configs ADD COLUMN IF NOT EXISTS is_custom boolean DEFAULT false"
        ))
    await init_redis()

    # Crear admin inicial si la tabla users está vacía
    from app.models.user import User, UserRole
    from app.core.auth import hash_password
    async with AsyncSessionLocal() as db:
        count = (await db.execute(select(func.count()).select_from(User))).scalar()
        if count == 0:
            db.add(User(
                username=settings.ADMIN_USERNAME,
                password_hash=hash_password(settings.ADMIN_PASSWORD),
                role=UserRole.ADMIN,
            ))
            await db.commit()

    # Seed api_configs por defecto si la tabla está vacía
    from app.models.api_config import ApiConfig
    async with AsyncSessionLocal() as db:
        count_apis = (await db.execute(select(func.count()).select_from(ApiConfig))).scalar()
        if count_apis == 0:
            defaults = [
                ApiConfig(
                    service_key="virustotal", display_name="VirusTotal", category="threat_intel",
                    description="Análisis de hashes de archivos y URLs contra 70+ motores antivirus.",
                    api_key_1=settings.VIRUSTOTAL_API_KEY, supports_dual_key=True,
                    is_enabled=bool(settings.VIRUSTOTAL_API_KEY), website_url="https://virustotal.com",
                ),
                ApiConfig(
                    service_key="shodan", display_name="Shodan", category="threat_intel",
                    description="Reconocimiento de puertos, OS y CVEs por IP.",
                    api_key_1=settings.SHODAN_API_KEY,
                    is_enabled=bool(settings.SHODAN_API_KEY), website_url="https://shodan.io",
                ),
                ApiConfig(
                    service_key="abuseipdb", display_name="AbuseIPDB", category="reputation",
                    description="Base de datos de IPs reportadas por abuso (spam, ataques, bots).",
                    api_key_1=settings.ABUSEIPDB_API_KEY,
                    is_enabled=bool(settings.ABUSEIPDB_API_KEY), website_url="https://abuseipdb.com",
                ),
                ApiConfig(
                    service_key="otx", display_name="AlienVault OTX", category="threat_intel",
                    description="Threat intelligence de la comunidad: IPs, dominios y hashes con pulses.",
                    api_key_1=settings.OTX_API_KEY,
                    is_enabled=True, free_tier=True, website_url="https://otx.alienvault.com",
                ),
                ApiConfig(
                    service_key="urlscan", display_name="URLScan.io", category="threat_intel",
                    description="Escaneo y captura de pantalla de URLs sospechosas.",
                    api_key_1=settings.URLSCAN_API_KEY,
                    is_enabled=bool(settings.URLSCAN_API_KEY), website_url="https://urlscan.io",
                ),
                ApiConfig(
                    service_key="ipwho", display_name="ipwho.is", category="geo",
                    description="Geolocalización de IPs: país, ciudad, ISP, coordenadas. Gratuito, sin key.",
                    free_tier=True, is_enabled=True, website_url="https://ipwho.is",
                ),
            ]
            for d in defaults:
                db.add(d)
            await db.commit()

    yield
    # Shutdown
    await close_redis()


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix=settings.API_V1_PREFIX, tags=["analisis"])
app.include_router(auth_router, prefix=f"{settings.API_V1_PREFIX}/auth", tags=["auth"])
app.include_router(settings_router, prefix=settings.API_V1_PREFIX, tags=["settings"])


@app.get("/health")
async def health():
    return {"status": "ok", "version": settings.APP_VERSION}


@app.get("/")
async def root():
    return {"message": "Fauxand API", "docs": "/docs"}
