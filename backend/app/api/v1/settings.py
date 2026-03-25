from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List
from datetime import datetime
import httpx

from app.core.database import get_db
from app.core.auth import require_admin
from app.models.api_config import ApiConfig
from app.models.user import User
from app.schemas.api_config import ApiConfigResponse, ApiConfigUpdate, ApiConfigCreate

router = APIRouter()


def _safe(obj: ApiConfig) -> ApiConfigResponse:
    return ApiConfigResponse.from_orm_safe(obj)


@router.get("/settings/apis", response_model=List[ApiConfigResponse])
async def list_api_configs(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    """Lista todas las configuraciones de API (solo admin)."""
    result = await db.execute(select(ApiConfig).order_by(ApiConfig.id))
    configs = result.scalars().all()
    return [_safe(c) for c in configs]


@router.post("/settings/apis", response_model=ApiConfigResponse, status_code=201)
async def create_api_config(
    body: ApiConfigCreate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """Crea una nueva integración de API personalizada (solo admin)."""
    # Generar service_key único
    base_key = body.to_service_key()
    service_key = base_key
    suffix = 2
    while (await db.execute(
        select(ApiConfig).where(ApiConfig.service_key == service_key)
    )).scalar_one_or_none():
        service_key = f"{base_key}_{suffix}"
        suffix += 1

    config = ApiConfig(
        service_key=service_key,
        display_name=body.display_name,
        category=body.category,
        description=body.description,
        website_url=body.website_url,
        api_key_1=body.api_key_1 if body.api_key_1 else None,
        free_tier=body.free_tier,
        supports_dual_key=body.supports_dual_key,
        is_enabled=True,
        is_custom=True,
        active_slot=1,
        updated_by=admin.username,
        updated_at=datetime.utcnow(),
    )
    db.add(config)
    await db.commit()
    await db.refresh(config)
    return _safe(config)


@router.put("/settings/apis/{service_key}", response_model=ApiConfigResponse)
async def update_api_config(
    service_key: str,
    body: ApiConfigUpdate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    """Actualiza una configuración de API (solo admin).
    Campo vacío '' limpia la key. Campo None no se toca.
    """
    config = (await db.execute(
        select(ApiConfig).where(ApiConfig.service_key == service_key)
    )).scalar_one_or_none()

    if not config:
        raise HTTPException(status_code=404, detail=f"Servicio '{service_key}' no encontrado")

    if body.api_key_1 is not None:
        config.api_key_1 = body.api_key_1 if body.api_key_1 != "" else None

    if body.api_key_2 is not None:
        config.api_key_2 = body.api_key_2 if body.api_key_2 != "" else None

    if body.active_slot is not None:
        if body.active_slot not in (1, 2):
            raise HTTPException(status_code=422, detail="active_slot debe ser 1 o 2")
        config.active_slot = body.active_slot

    if body.is_enabled is not None:
        config.is_enabled = body.is_enabled

    if body.supports_dual_key is not None:
        config.supports_dual_key = body.supports_dual_key
        # Si se desactiva dual key, limpiar key_2 y resetear slot activo
        if not body.supports_dual_key:
            config.api_key_2 = None
            config.active_slot = 1

    config.updated_by = admin.username
    config.updated_at = datetime.utcnow()

    await db.commit()
    await db.refresh(config)
    return _safe(config)


@router.delete("/settings/apis/{service_key}", status_code=204)
async def delete_api_config(
    service_key: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    """Elimina una integración personalizada (solo admin, no elimina las APIs del sistema)."""
    config = (await db.execute(
        select(ApiConfig).where(ApiConfig.service_key == service_key)
    )).scalar_one_or_none()

    if not config:
        raise HTTPException(status_code=404, detail=f"Servicio '{service_key}' no encontrado")

    if not config.is_custom:
        raise HTTPException(
            status_code=400,
            detail="No se pueden eliminar las APIs del sistema. Solo se pueden deshabilitar."
        )

    await db.delete(config)
    await db.commit()


@router.post("/settings/apis/{service_key}/test")
async def test_api_config(
    service_key: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    """Prueba la key activa del servicio haciendo una llamada real (solo admin)."""
    config = (await db.execute(
        select(ApiConfig).where(ApiConfig.service_key == service_key)
    )).scalar_one_or_none()

    if not config:
        raise HTTPException(status_code=404, detail=f"Servicio '{service_key}' no encontrado")

    # Obtener la key activa
    active_key = ""
    if config.active_slot == 2 and config.api_key_2:
        active_key = config.api_key_2
    elif config.api_key_1:
        active_key = config.api_key_1

    ok = False
    message = ""

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            if service_key == "virustotal":
                if not active_key:
                    ok = False
                    message = "No hay API key configurada"
                else:
                    empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    r = await client.get(
                        f"https://www.virustotal.com/api/v3/files/{empty_hash}",
                        headers={"x-apikey": active_key},
                    )
                    if r.status_code in (200, 404):
                        ok = True
                        message = "Conexión exitosa con VirusTotal"
                    elif r.status_code == 401:
                        ok = False
                        message = "API key inválida (401 Unauthorized)"
                    elif r.status_code == 429:
                        ok = False
                        message = "Límite de tasa excedido (429 Too Many Requests)"
                    else:
                        ok = False
                        message = f"Error HTTP {r.status_code}"

            elif service_key == "shodan":
                if not active_key:
                    ok = False
                    message = "No hay API key configurada"
                else:
                    r = await client.get(
                        "https://api.shodan.io/api-info",
                        params={"key": active_key},
                    )
                    if r.status_code == 200:
                        data = r.json()
                        plan = data.get("plan", "unknown")
                        ok = True
                        message = f"Conexión exitosa con Shodan (plan: {plan})"
                    elif r.status_code == 401:
                        ok = False
                        message = "API key inválida (401 Unauthorized)"
                    else:
                        ok = False
                        message = f"Error HTTP {r.status_code}"

            elif service_key == "abuseipdb":
                if not active_key:
                    ok = False
                    message = "No hay API key configurada"
                else:
                    r = await client.get(
                        "https://api.abuseipdb.com/api/v2/check",
                        params={"ipAddress": "8.8.8.8", "maxAgeInDays": "90"},
                        headers={"Key": active_key, "Accept": "application/json"},
                    )
                    if r.status_code == 200:
                        ok = True
                        message = "Conexión exitosa con AbuseIPDB"
                    elif r.status_code == 401:
                        ok = False
                        message = "API key inválida (401 Unauthorized)"
                    elif r.status_code == 429:
                        ok = False
                        message = "Límite de tasa excedido (429 Too Many Requests)"
                    else:
                        ok = False
                        message = f"Error HTTP {r.status_code}"

            elif service_key == "otx":
                headers = {}
                if active_key:
                    headers["X-OTX-API-KEY"] = active_key
                r = await client.get(
                    "https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general",
                    headers=headers,
                )
                if r.status_code == 200:
                    ok = True
                    key_status = "con key" if active_key else "sin key (modo gratuito)"
                    message = f"Conexión exitosa con AlienVault OTX ({key_status})"
                elif r.status_code == 403:
                    ok = False
                    message = "API key inválida o acceso denegado (403)"
                elif r.status_code == 429:
                    ok = False
                    message = "Límite de tasa excedido (429 Too Many Requests)"
                else:
                    ok = False
                    message = f"Error HTTP {r.status_code}"

            elif service_key == "urlscan":
                if not active_key:
                    ok = False
                    message = "No hay API key configurada"
                else:
                    r = await client.get(
                        "https://urlscan.io/user/quotas",
                        headers={"API-Key": active_key},
                    )
                    if r.status_code in (200, 400):
                        ok = True
                        message = "Conexión exitosa con URLScan.io"
                    elif r.status_code == 401:
                        ok = False
                        message = "API key inválida (401 Unauthorized)"
                    else:
                        ok = False
                        message = f"Error HTTP {r.status_code}"

            elif service_key == "ipwho":
                r = await client.get("https://ipwho.is/8.8.8.8")
                if r.status_code == 200:
                    data = r.json()
                    if data.get("success"):
                        ok = True
                        message = f"ipwho.is activo — 8.8.8.8 → {data.get('country', 'N/D')}"
                    else:
                        ok = False
                        message = f"ipwho.is devolvió error: {data.get('message', 'desconocido')}"
                else:
                    ok = False
                    message = f"Error HTTP {r.status_code}"

            elif config.website_url:
                # APIs personalizadas: intentar GET al website_url como comprobación básica
                if not active_key and not config.free_tier:
                    ok = False
                    message = "No hay API key configurada"
                else:
                    try:
                        r = await client.get(config.website_url, follow_redirects=True)
                        if r.status_code < 500:
                            ok = True
                            message = f"Sitio accesible — HTTP {r.status_code}"
                        else:
                            ok = False
                            message = f"El sitio devolvió HTTP {r.status_code}"
                    except Exception:
                        ok = False
                        message = "No se pudo conectar con el sitio"

            else:
                ok = False
                message = "Servicio sin URL ni lógica de prueba configurada"

    except httpx.TimeoutException:
        ok = False
        message = "Timeout al conectar con el servicio (>15s)"
    except Exception as e:
        ok = False
        message = f"Error de conexión: {str(e)}"

    # Actualizar estado del test en BD
    config.last_tested_at = datetime.utcnow()
    config.last_test_status = "ok" if ok else "error"
    config.last_test_message = message
    await db.commit()

    return {"ok": ok, "message": message}
