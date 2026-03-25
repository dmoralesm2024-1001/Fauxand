# Fauxand — Email Threat Analyzer

Plataforma web para análisis forense de correos electrónicos sospechosos. Clasifica amenazas usando un motor de scoring propio integrado con APIs externas de reputación.

## Características principales

- Análisis de archivos `.eml` y `.msg`
- Clasificación automática: **MALWARE / PHISHING / SPAM / MARKETING / CLEAN / UNKNOWN**
- Integración con VirusTotal, Shodan, AbuseIPDB, AlienVault OTX, URLScan.io
- Mapa mundial de IPs analizadas
- Panel de IOCs con marcado manual por el analista
- Generación de reportes PDF y presentaciones PPTX
- Autenticación JWT con roles (admin / analista)
- Dashboard con gráficos y estadísticas por período
- Backup automático de base de datos

## Stack tecnológico

| Capa | Tecnología |
|------|-----------|
| Backend | FastAPI + Python 3.11 |
| Base de datos | PostgreSQL 16 |
| Cola de tareas | Celery + Redis 7 |
| Frontend | React 18 + TypeScript + Vite + Tailwind CSS |
| Infraestructura | Docker Compose |

---

## Requisitos previos

- [Docker](https://docs.docker.com/get-docker/) 24+
- [Docker Compose](https://docs.docker.com/compose/install/) v2+
- Git

---

## Instalación

### 1. Clonar el repositorio

```bash
git clone https://github.com/dmoralesm2024-1001/Fauxand.git
cd Fauxand
```

### 2. Configurar variables de entorno

```bash
cp backend/.env.example backend/.env
```

Edita `backend/.env` y completa los valores obligatorios:

```env
# Clave secreta para JWT — usa una cadena aleatoria larga
SECRET_KEY=pon_aqui_una_clave_secreta_larga

# Credenciales del administrador inicial
ADMIN_USERNAME=admin
ADMIN_PASSWORD=tu_contraseña_segura
```

Las APIs externas son opcionales. Sin ellas el sistema funciona con el motor de scoring interno únicamente.

| Variable | Servicio | Efecto sin clave |
|----------|---------|-----------------|
| `VIRUSTOTAL_API_KEY` | VirusTotal | No analiza hashes ni URLs |
| `SHODAN_API_KEY` | Shodan | No consulta puertos/CVEs |
| `ABUSEIPDB_API_KEY` | AbuseIPDB | Score de abuso en 0 |
| `OTX_API_KEY` | AlienVault OTX | Funciona con rate limit reducido |
| `URLSCAN_API_KEY` | URLScan.io | No toma capturas de URLs |

### 3. Construir e iniciar

```bash
docker compose up -d --build
```

Esto levanta 6 servicios: `postgres`, `redis`, `backend`, `celery_worker`, `frontend`, `backup`.

La primera vez puede tardar varios minutos mientras descarga las imágenes base.

### 4. Acceder

| Servicio | URL |
|---------|-----|
| Frontend | http://localhost:5173 |
| API / Swagger | http://localhost:8000/docs |

Inicia sesión con las credenciales configuradas en `ADMIN_USERNAME` / `ADMIN_PASSWORD`.

---

## Uso básico

1. **Subir correo** — arrastra un archivo `.eml` o `.msg` en la página de carga
2. **Ver análisis** — el sistema procesa el correo y muestra veredicto, score, evidencias, mapa de IPs, IOCs y recomendaciones
3. **Marcar IOCs** — en el panel IOC puedes marcar manualmente URLs, IPs o dominios como maliciosos; se incluyen automáticamente en los reportes
4. **Generar reporte** — descarga PDF o presentación PPTX desde el detalle del análisis o seleccionando múltiples correos en el historial

---

## Detener los servicios

```bash
# Detener (conserva los datos)
docker compose down

# Detener y eliminar todos los datos
docker compose down -v
```

> **Importante:** usar `docker compose down -v` elimina la base de datos permanentemente.

---

## Actualizar

```bash
git pull
docker compose up -d --build
```

---

## Estructura del proyecto

```
Fauxand/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # Endpoints REST
│   │   ├── services/        # Motor de análisis, integraciones, reportes
│   │   ├── models/          # Modelos SQLAlchemy
│   │   ├── tasks/           # Tareas Celery asíncronas
│   │   └── core/            # Configuración, BD, autenticación JWT
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── pages/           # Dashboard, Upload, Historial, Detalle, Configuraciones
│   │   ├── components/      # Componentes reutilizables
│   │   └── services/        # Cliente HTTP
│   └── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## Licencia

Uso interno. Todos los derechos reservados.
