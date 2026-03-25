# CONTEXT — Email Threat Analyzer

> Actualizado: 2026-03-13

---

## Descripcion General

Aplicacion web para analisis de correos electronicos maliciosos. El usuario sube archivos `.eml` o `.msg`, el sistema los parsea, consulta APIs externas de reputacion (VirusTotal, AbuseIPDB, Shodan, AlienVault OTX, URLScan.io, ip-api.com) y clasifica la amenaza con un motor de scoring propio. Los resultados se muestran en un dashboard con graficos, mapa mundial de IPs y un historial navegable.

---

## Stack Tecnologico

| Capa | Tecnologia | Version |
|------|-----------|---------|
| Backend API | FastAPI + Uvicorn | 0.115.0 / 0.32.0 |
| Lenguaje | Python | 3.11 |
| ORM | SQLAlchemy (async) | 2.0.36 |
| Base de datos | PostgreSQL | 16 |
| Cache / Broker | Redis | 7 |
| Cola de tareas | Celery | 5.4.0 |
| Monitoreo colas | Flower | 2.0.1 |
| Parser MSG | extract-msg | 0.55.0 |
| Validacion | Pydantic + pydantic-settings | 2.10.3 / 2.6.1 |
| HTTP async | httpx + aiohttp | 0.28.1 / 3.11.10 |
| PDF analysis | pymupdf | 1.24.9 |
| Image handling | pillow | 11.0.0 |
| Frontend | React + TypeScript | 18.2.0 / 5.3.3 |
| Build tool | Vite | 5.0.12 |
| Estilos | Tailwind CSS | 3.4.1 |
| Data fetching | TanStack React Query | 5.17.19 |
| HTTP client FE | axios | 1.6.5 |
| Graficos | recharts | 2.10.4 |
| Mapas | react-simple-maps | 3.0.0 |
| Upload UI | react-dropzone | 14.2.3 |
| Iconos | lucide-react | 0.309.0 |

---

## Estructura de Directorios

```
email-final/
├── backend/
│   ├── app/
│   │   ├── main.py                    # Inicializacion FastAPI, CORS, lifespan
│   │   ├── api/v1/endpoints.py        # Rutas REST (upload, analysis, stats, geo, delete)
│   │   ├── core/
│   │   │   ├── config.py              # Configuracion centralizada (Pydantic Settings)
│   │   │   ├── database.py            # SQLAlchemy async engine + sessionmaker
│   │   │   └── redis.py               # Cliente Redis global
│   │   ├── models/email.py            # ORM: tabla email_analyses
│   │   ├── schemas/email.py           # Pydantic response schemas
│   │   ├── services/
│   │   │   ├── email_parser.py        # Parsea EML/MSG, extrae metadatos + forense adjuntos
│   │   │   ├── threat_analyzer.py     # Motor de scoring, clasificacion, build_evidence
│   │   │   ├── virustotal_service.py  # API VirusTotal v3 (hashes + URLs)
│   │   │   ├── reputation.py          # AbuseIPDB — reputacion de IPs
│   │   │   ├── shodan_service.py      # Shodan host lookup (puertos, CVEs)
│   │   │   ├── otx_service.py         # AlienVault OTX (IPs, dominios, hashes)
│   │   │   ├── urlscan_service.py     # URLScan.io (escaneo + screenshot de URLs)
│   │   │   └── ipgeo_service.py       # ip-api.com — geolocalizacion gratuita (sin key)
│   │   └── tasks/
│   │       ├── celery_app.py          # Configuracion Celery
│   │       └── email_tasks.py         # Tarea async: analyze_email_task (12 pasos)
│   ├── alembic/versions/              # Migraciones (BD se crea en lifespan)
│   ├── Dockerfile
│   ├── requirements.txt
│   └── .env                           # Variables de entorno + API keys
│
├── frontend/
│   ├── src/
│   │   ├── main.tsx                   # Punto de entrada React
│   │   ├── App.tsx                    # Router + Navbar
│   │   ├── pages/
│   │   │   ├── Dashboard.tsx          # Estadisticas + graficos + mapa mundial de IPs
│   │   │   ├── UploadPage.tsx         # Drag-drop + deteccion de duplicados
│   │   │   ├── AnalysesList.tsx       # Historial con filtros/busqueda
│   │   │   └── AnalysisDetail.tsx     # Detalles completos + mapa IP + evidencias
│   │   ├── components/
│   │   │   ├── ThreatBadge.tsx        # Badge visual por tipo de amenaza
│   │   │   └── StatusBadge.tsx        # Badge visual por estado
│   │   ├── services/api.ts            # Cliente axios con todas las llamadas a la API
│   │   └── types/analysis.ts          # Interfaces TypeScript completas
│   ├── vite.config.ts                 # Proxy /api → http://backend:8000
│   ├── tailwind.config.js
│   ├── package.json
│   ├── Dockerfile
│   └── .env                           # VITE_API_URL=http://localhost:8000
│
├── docker-compose.yml                 # Orquestacion de 5 servicios
├── INSTALAR.sh                        # Script de instalacion completo
└── README.md
```

---

## Servicios Docker

| Servicio | Imagen | Puerto | Depende de |
|---------|--------|--------|-----------|
| postgres | postgres:16-alpine | 5432 | — |
| redis | redis:7-alpine | 6379 | — |
| backend | build ./backend | 8000 | postgres, redis |
| celery_worker | build ./backend | — | backend |
| frontend | build ./frontend | 5173 | — |

Volumen compartido para archivos subidos: `/tmp/email_uploads` (entre backend y celery_worker).

---

## URLs Locales

| Servicio | URL |
|---------|-----|
| Frontend | http://localhost:5173 |
| Backend API | http://localhost:8000 |
| Swagger UI | http://localhost:8000/docs |
| PostgreSQL | localhost:5432 |
| Redis | localhost:6379 |

---

## API Endpoints

```
POST   /api/v1/upload                  Sube archivo EML/MSG → detecta duplicados → crea tarea Celery
GET    /api/v1/analysis/{id}           Detalle completo + genera threat_evidence dinamicamente
GET    /api/v1/analyses                Lista paginada (params: skip, limit=20)
GET    /api/v1/stats                   Estadisticas por fecha (params: date_from, date_to ISO)
DELETE /api/v1/analysis/{id}           Elimina analisis (204)
GET    /api/v1/geo                     Marcadores geograficos de todas las IPs analizadas
GET    /health                         Health check
```

---

## Modelo de Datos: `email_analyses`

| Campo | Tipo | Descripcion |
|-------|------|-------------|
| id | PK | |
| filename, file_size, file_hash | str/int | Metadatos del archivo |
| subject, sender, recipient | str | Headers del correo |
| status | enum | PENDING / PROCESSING / COMPLETED / FAILED |
| threat_type | enum | MALWARE / PHISHING / SPAM / MARKETING / CLEAN / UNKNOWN |
| threat_score | float 0-100 | Score global |
| threat_subtype | str | Descripcion especifica (ej: "Spear phishing") |
| source_ips, destination_ips | JSON[] | IPs extraidas de headers |
| urls, domains | JSON[] | URLs y dominios del cuerpo |
| has_attachments, attachment_count | bool/int | Adjuntos |
| attachments_info | JSON | Lista de adjuntos con hash, VT, OTX, forense |
| spf_result, dkim_result, dmarc_result | str | Autenticacion email |
| ip_reputation | JSON | AbuseIPDB + Shodan + ip-api.com + OTX por IP |
| domain_reputation | JSON | VT por URLs + OTX por dominios |
| url_screenshots | JSON | Resultados URLScan.io (uuid, screenshot_url, veredicto) |
| header_analysis | JSON | Reply-To, Return-Path, X-Mailer, mismatches |
| phishing_indicators | JSON | Score + subject/sender/body/signature analysis |
| malware_indicators | JSON | Score + ransomware_score |
| spam_indicators | JSON | Score |
| recommendations | JSON | Lista de recomendaciones de accion |
| verdict_reason, confidence_score | str/float | Justificacion |
| headers_raw, body_text, body_html | text | Contenido crudo |
| created_at, updated_at, processing_time | datetime/float | Timestamps |

---

## Motor de Analisis: ThreatAnalyzer

`threat_analyzer.py` (archivo unico — 1400+ lineas) contiene toda la logica.

### Clase ThreatSubtype
Constantes de subtipos: Phishing generico, Spear phishing, Facturas falsas, Actualizacion de cuenta, Spoofing, BEC, Estafa nigeriana, Estafa comun, Malware adjunto, Malware enlace, Ransomware, Spam publicitario, Limpio, Desconocido.

### Metodo principal: `ThreatAnalyzer.analyze()`
Acepta 13 parametros: subject, body_text, body_html, sender, urls, domains, attachments, ip_rep, spf, dkim, dmarc, signature, header_analysis.
Retorna: `(ThreatType, score, verdict, indicators_dict, subtype, recommendations)`

### Sub-metodos de scoring
- `_analyze_subject()` — palabras clave, mayusculas, exclamaciones, urgencia
- `_analyze_sender()` — suplantacion de marca, TLDs sospechosos, proveedores gratuitos, typosquatting
- `_analyze_signature()` — presencia/ausencia de firma profesional
- `_analyze_body()` — solicitud de credenciales, amenazas, HTML oculto, formularios externos
- `_phishing()` — combina todos los sub-scores + auth headers + URL shorteners
- `_malware()` — extensiones peligrosas, VT positivos, macros, ZIPs anidados, PDF con JS
- `_ransomware()` — keywords (bitcoin, decrypt, countdown, etc.)
- `_spam()` — CAPS excesivos, multiples URLs, keywords spam

### Deteccion de typosquatting
`_levenshtein()` + `_check_typosquatting()` — distancia de edicion 1 contra 30+ marcas conocidas.

### Analisis de headers
`_analyze_headers()` — Reply-To mismatch, Return-Path mismatch, X-Mailer sospechoso.

### Clasificacion de subtipos
`_classify_subtype()` — determina el subtipo especifico segun el tipo de amenaza y keywords del texto.

### Recomendaciones
`_generate_recommendations()` — lista de acciones sugeridas contextualizada por el tipo de amenaza.

### Evidencias estructuradas
`ThreatAnalyzer.build_evidence()` — metodo estatico llamado desde el endpoint GET /analysis/{id}.
Construye una lista de `ThreatEvidence` con: type (AUTH/ADJUNTO/URL/DOMINIO/IP/REMITENTE/HEADER/CUERPO), value, severity (critical/high/medium/low), reason, threat_category. Ordena por severidad y deduplica.

**Thresholds:**
- Phishing: score >= 70
- Malware: score >= 80
- Spam: score >= 60

---

## Parser de Correos: EmailParser

`email_parser.py` soporta:
- `.eml` via `email.parser.BytesParser` (RFC 822)
- `.msg` via `extract_msg.Message` (formato Outlook)

Extrae:
- Metadatos: subject, sender, to, date
- Cuerpo: text y HTML
- Headers crudos
- Adjuntos con SHA256, extension, tipo MIME, forense (macros, PDF con JS/auto-action, mismatch de extension)
- Analisis forense de documentos Office (macros via zipfile) y PDF (via pymupdf)
- IPs publicas desde headers "Received"
- URLs via regex
- Dominios desde URLs
- SPF / DKIM / DMARC desde headers
- Firma del correo (detect. de bloque de firma)
- Analisis de headers: Reply-To, Return-Path, X-Mailer, X-Originating-IP

**Extensiones peligrosas reconocidas:**
`exe, dll, scr, bat, cmd, com, pif, vbs, js, jar, zip, rar, 7z, iso, msi, ps1, hta, reg, lnk, wsf, jse, vbe, wsh, cpl, inf, docm, xlsm, pptm`

---

## Flujo Completo de Analisis (12 pasos)

```
1. Usuario sube archivo en /upload (drag-drop)
2. Frontend → POST /api/v1/upload (FormData)
3. Backend detecta duplicados por SHA256 (409 si ya existe + COMPLETED)
4. Backend crea EmailAnalysis (status=PENDING)
5. Backend guarda archivo en /tmp/email_uploads
6. Backend dispara Celery task: analyze_email_task(id, path, filename)
7. Frontend redirige a /analysis/:id (auto-refresh cada 2s si PENDING/PROCESSING)

8. [Celery Worker] analyze_email_task:
   1. Marca status=PROCESSING
   2. Parsea archivo (EML/MSG) → extrae todos los campos
   3. Calcula SHA256 del archivo
   4. Extrae IPs, URLs, dominios, auth headers, analisis de headers
   5. Analiza adjuntos (hash, extension, forense macros/PDF)
   6. VirusTotal + OTX por hashes de adjuntos
   7. AbuseIPDB + Shodan + ip-api.com + OTX por cada IP origen (max 3)
   8. OTX por dominios (max 5, solo si is_known_threat)
   9. VirusTotal por URLs sospechosas (max 3: .exe/.zip/shorteners)
  10. URLScan.io por URLs de riesgo (max 3: shorteners, IPs directas, TLDs sospechosos)
  11. ThreatAnalyzer.analyze() → score, tipo, subtipo, indicadores, recomendaciones
  12. Guarda todo en BD → status=COMPLETED (o FAILED si error)
      Elimina archivo temporal. Timeout: 300 segundos.

9. Frontend detecta COMPLETED y muestra resultados completos
```

---

## Integraciones Externas

| Servicio | Proposito | Clave en .env | Sin key |
|---------|-----------|--------------|---------|
| VirusTotal API v3 | Hash adjuntos + URLs | VIRUSTOTAL_API_KEY | Omite analisis VT |
| AbuseIPDB | Reputacion de IPs | ABUSEIPDB_API_KEY | Devuelve score=0 |
| Shodan | Puertos/OS/CVEs de IPs | SHODAN_API_KEY | Omite lookup Shodan |
| AlienVault OTX | IPs, dominios, hashes | OTX_API_KEY | Funciona sin key (rate limit menor) |
| URLScan.io | Screenshot + veredicto de URLs | URLSCAN_API_KEY | Omite escaneo |
| ip-api.com | Geolocalizacion de IPs | — (gratuito) | Siempre activo (45 req/min) |

> En el `.env` actual: VirusTotal y Shodan tienen keys. AbuseIPDB, OTX y URLScan estan vacias.

---

## Configuracion Principal (`backend/.env`)

```env
APP_NAME=Email Threat Analyzer
APP_VERSION=1.0.0
DEBUG=True
ENVIRONMENT=development
API_V1_PREFIX=/api/v1
SECRET_KEY=supersecretkey12345678901234567890abc
DATABASE_URL=postgresql+asyncpg://postgres:postgres@postgres:5432/email_analyzer
REDIS_URL=redis://redis:6379/0
CELERY_BROKER_URL=redis://redis:6379/1
CELERY_RESULT_BACKEND=redis://redis:6379/2
BACKEND_CORS_ORIGINS=["http://localhost:5173","http://localhost:3000"]
MAX_UPLOAD_SIZE=26214400   # 25 MB
ALLOWED_EXTENSIONS=[".eml",".msg"]
VIRUSTOTAL_API_KEY=<key>
SHODAN_API_KEY=<key>
ABUSEIPDB_API_KEY=
OTX_API_KEY=
URLSCAN_API_KEY=
PHISHING_SCORE_THRESHOLD=70
MALWARE_SCORE_THRESHOLD=80
SPAM_SCORE_THRESHOLD=60
```

---

## Frontend: Paginas y Auto-refresh

| Pagina | Ruta | Auto-refresh |
|--------|------|-------------|
| Dashboard | / | Cada 10s |
| Upload | /upload | — |
| Historial | /analyses | Cada 5s |
| Detalle | /analysis/:id | Cada 2s (si PENDING/PROCESSING) |

### Dashboard muestra:
- Mapa mundial (`react-simple-maps`) con marcadores de IPs analizadas (endpoint `/geo`)
- Grafico de torta: distribucion por `threat_type`
- Grafico de barras apilado: analisis por dia con desglose por tipo
- Grafico de subtipos: top amenazas especificas
- Cards: total analisis, amenazas recientes (24h), tiempo promedio, filtro de fechas

### AnalysisDetail muestra:
- Header con score, tipo, subtipo, veredicto, recomendaciones
- Tabla de evidencias estructuradas (ThreatEvidence) ordenadas por severidad
- Autenticacion SPF/DKIM/DMARC
- Analisis de headers (Reply-To, Return-Path, X-Mailer)
- Adjuntos con forense, VT, OTX
- IPs origen con mapa (`react-simple-maps`), reputacion AbuseIPDB + Shodan + OTX
- URLs con resultados URLScan (screenshots) y VT
- Dominios con OTX
- Cuerpo del correo (HTML/texto) con toggle

---

## Consideraciones Tecnicas

- **BD se crea en lifespan**: `Base.metadata.create_all()` — no se usan migraciones Alembic
- **CORS**: `allow_origins=["*"]` en `main.py` (abierto para desarrollo)
- **Archivos temporales**: se eliminan automaticamente tras el analisis
- **Celery pool**: `-P solo` (single process) en docker-compose
- **Autenticacion JWT**: codigo base presente (python-jose, passlib) pero no implementado en endpoints
- **Deteccion de duplicados**: por SHA256 en endpoint `/upload`, retorna 409 con datos del analisis existente
- **build_evidence**: metodo estatico en ThreatAnalyzer, se ejecuta en cada GET /analysis/{id} (no persiste en BD)
- **ip-api.com**: servicio de geolocalizacion gratuito, se llama solo cuando AbuseIPDB no devuelve pais
- **OTX sin key**: la API publica de OTX funciona sin clave pero con rate limits menores
- **REGLA USUARIO — iframe sin sandbox**: el visor de correos NUNCA debe tener el atributo `sandbox`. Regla explícita e inamovible.

---

## Cambios sesión 2026-03-13

### Logo del header en reportes PDF
- `backend/app/assets/header_logo.png` reemplazado por `SONDA_blanco.png` (logo SONDA blanco para fondos oscuros).
- `backend/app/assets/template.docx`: `word/media/image10.png` (logo del header2.xml) reemplazado con el nuevo logo.
- Backup del template original guardado en `backend/app/assets/template.docx.bak`.
- La imagen del header está en `word/header2.xml` → relación `rId1` → `word/media/image10.png`.

### Gráficos en el reporte de período (`GET /api/v1/stats/report`)
- **Nuevo servicio** `backend/app/services/chart_service.py`: genera dashboard PNG con 4 gráficos en tema oscuro profesional usando matplotlib.
  - Gráfico 1: Dona — distribución de amenazas con totalizador central.
  - Gráfico 2: Barras apiladas diarias — tendencia temporal por tipo de amenaza.
  - Gráfico 3: Barras horizontales — top 8 subtipos con gradiente de color.
  - Gráfico 4: Score promedio por tipo con líneas de umbral SPAM/PHISHING/MALWARE.
  - Badge de nivel de riesgo (BAJO/MEDIO/ALTO/CRÍTICO) calculado dinámicamente.
- **`report_service.py`**: nueva función `_inject_chart_page()` que inyecta el PNG como tercera página del DOCX (page break + imagen inline 16cm, relación `rIdChart01`).
- **`endpoints.py`**: 2 queries adicionales en `GET /stats/report`:
  - `AVG(threat_score) GROUP BY threat_type` → score promedio por tipo.
  - `COUNT(*) GROUP BY DATE(created_at), threat_type` → tendencia diaria por tipo.
  - Gráficos generados en executor antes de la generación del PDF. Si matplotlib falla, el reporte se genera igual sin gráficos (degradación graceful).
- **`requirements.txt`**: añadido `matplotlib==3.9.2`.
- Estructura del PDF resultante: **Portada → Tabla de datos → Dashboard visual**.

---

## Cambios sesión 2026-03-12

### Fix: botones de Configuraciones no funcionaban
- `backend/app/api/v1/settings.py`: `datetime.now(timezone.utc)` → `datetime.utcnow()` (asyncpg rechaza datetimes con timezone en columnas DateTime sin tz=True → 500)
- `frontend/src/pages/ConfiguracionesPage.tsx`: guard `if (user.role !== 'admin')` movido después de los hooks (Rules of Hooks). Agregado estado `saveError` en `ApiCard` con mensaje visible cuando falla toggle o guardado de key.

### Gestión de APIs: crear y eliminar integraciones
- `backend/app/models/api_config.py`: columna `is_custom = Column(Boolean, default=False)` — distingue APIs del sistema vs personalizadas.
- `backend/app/main.py`: migración `ALTER TABLE api_configs ADD COLUMN IF NOT EXISTS is_custom boolean DEFAULT false` en lifespan.
- `backend/app/schemas/api_config.py`: `ApiConfigResponse` incluye `is_custom`. Nueva clase `ApiConfigCreate` con validadores (nombre no vacío, categoría en lista permitida, generación de `service_key` tipo slug).
- `backend/app/api/v1/settings.py`:
  - `POST /settings/apis` — crea nueva integración custom (service_key generado automáticamente, con sufijo numérico si colisión).
  - `DELETE /settings/apis/{service_key}` — elimina solo si `is_custom=True`; las APIs del sistema no se pueden borrar (400).
  - Test para APIs custom: si tienen `website_url`, hace GET y verifica que responda <500.
- `frontend/src/services/api.ts`: tipo `ApiConfigCreate`, métodos `settingsApi.createApi()` y `settingsApi.deleteApi()`.
- `frontend/src/pages/ConfiguracionesPage.tsx`:
  - Botón "Nueva API" en el header → despliega `AddApiForm` (nombre, categoría dropdown, URL, descripción, API key con show/hide, checkboxes gratuita/dual-key).
  - Cards personalizadas muestran badge "Personalizada" y ícono de papelera con confirmación inline antes de eliminar.
  - Sección nueva "Integraciones Personalizadas" aparece automáticamente si hay custom con `category=custom`.
  - `ApiSection` refactorizado como componente para evitar repetición.

---

## Cambios sesión 2026-03-11

### Página Configuraciones + Gestión de APIs
- Nuevo modelo `ApiConfig` en `backend/app/models/api_config.py` — tabla `api_configs` con soporte de dos keys por servicio (rotación VT), slot activo, estado de test, free_tier flag.
- Schemas Pydantic en `backend/app/schemas/api_config.py` — respuestas sanitizadas (keys nunca expuestas completas, solo preview últimos 4 chars).
- Router `backend/app/api/v1/settings.py` — `GET /settings/apis`, `PUT /settings/apis/{service_key}`, `POST /settings/apis/{service_key}/test`. Admin only.
- `backend/app/main.py` — registra `settings_router`, seed de 6 `ApiConfig` defaults en lifespan (VT, Shodan, AbuseIPDB, OTX, URLScan, ipwho.is).
- `backend/app/services/virustotal_service.py` — funciones aceptan `api_key: Optional[str] = None` para rotación desde BD.
- `backend/app/tasks/email_tasks.py` — al inicio del task fetch la key activa de VT desde `api_configs` y la pasa a todas las llamadas VT.
- `frontend/src/pages/ConfiguracionesPage.tsx` — página con tarjetas por API, toggle enable/disable, edición de keys con show/hide, VirusTotal con dual-slot y selector de activa, botón "Probar conexión" con resultado en vivo, tarjeta "Próximamente" para APIs custom.
- `frontend/src/services/api.ts` — `settingsApi` (listApis, updateApi, testApi).
- `frontend/src/App.tsx` — ruta `/settings`.
- `frontend/src/components/Sidebar.tsx` — link "Configuraciones" (admin only) con icono Settings.

### Ideas de reportes sugeridos (pendientes de implementar)
- Informe de campaña (emails con mismos indicadores en ventana de tiempo)
- Informe de IOCs exportable (CSV/PDF para bloquear en firewall)
- Resumen de remitentes recurrentes con historial de amenazas
- Informe mensual ejecutivo con KPIs y tendencia
- Informe de cobertura de APIs (ROI de integraciones)
- SLA de análisis (p50/p90/p99, alertas de volumen)
- Informe de marca suplantada en phishing

---

## Cambios sesión 2026-03-09

### Sistema de backup automático
- Servicio `backup` añadido a `docker-compose.yml`: ejecuta `pg_dump` cada hora, guarda en `./backups/db/`, elimina backups con >7 días. Sobrevive a `docker compose down -v`.
- Script manual `backup_db.sh` — hace dump con timestamp a `backups/db/`.
- Script de restauración `restore_db.sh` — muestra backups disponibles, pide confirmación.
- **IMPORTANTE**: `docker compose down -v` borra los volúmenes de PostgreSQL. Siempre usar `docker compose down` sin `-v` para preservar datos.

### Generación de reportes PDF con plantilla SONDA
- `backend/requirements.txt`: añadido `python-docx==1.1.2` y `reportlab==4.4.10`
- `backend/Dockerfile`: añadido `libreoffice` en apt-get (necesario para conversión DOCX→PDF)
- `backend/app/assets/template.docx`: plantilla SONDA copiada aquí
- `backend/app/services/report_service.py`: generación de PDF usando la plantilla DOCX real.
  - Rellena placeholders `[CLIENTE]`, `[Asunto]`, `[Fecha]` vía manipulación ZIP/XML directa
  - Inyecta datos en celdas de tabla via lxml (`_inject_text_in_cell`)
  - Convierte a PDF con LibreOffice (`soffice --headless --convert-to pdf`)
  - Fechas: solo `dd/mm/yyyy` (sin hora)
- `backend/app/api/v1/endpoints.py`: endpoint `GET /analysis/{id}/report?client=...` — devuelve PDF como blob
- `frontend/src/services/api.ts`: función `downloadReport(id, client)` — descarga PDF con nombre `reporte_{id}_{asunto}.pdf`
- `frontend/src/pages/AnalysisDetail.tsx`: botón "Reporte SONDA" (azul) con estado `exportingReport`

### Geolocalizacion de IPs en el mapa
- `backend/app/services/ipgeo_service.py`: cambiado de `ip-api.com` a `ipwho.is` (ip-api.com bloqueado por OpenDNS en red del contenedor → 302 redirect a bpb.opendns.com)
- `ipwho.is`: HTTPS, gratuito, sin key, devuelve `latitude`/`longitude` (mapeados a `lat`/`lon`)
- `backend/app/services/shodan_service.py`: añadidos campos `lat`, `lon`, `country`, `country_code`, `city`, `region` al retorno
- `backend/app/tasks/email_tasks.py`: `get_ip_geo()` se llama siempre (como primera fuente de geo), Shodan como fuente secundaria de enriquecimiento

### Parser de correos — fix emails no-multipart HTML
- `backend/app/services/email_parser.py`: en el bloque `else` (emails no-multipart), ahora verifica `msg.get_content_type()` para rutar el payload a `body_html` si es `text/html`, en vez de siempre a `body_text`
- Esto corrije correos como el de Nequi (`Content-Type: text/html; charset=utf-8; Content-Transfer-Encoding: quoted-printable`) que se mostraban como texto plano en lugar de HTML renderizado

### Frontend — visor de correos con auto-resize
- `AnalysisDetail.tsx` — `EmailPreviewPanel`: iframe sin sandbox (regla fija), altura auto-ajustable via `postMessage` desde el contenido del iframe
- **Bug fix**: `React.useEffect` estaba ubicado después de un `return null` condicional → violación de Rules of Hooks → rompía las pestañas de la página. Corregido moviendo el hook antes del early return.

### Pestañas (tabs) de AnalysisDetail
- Tabs: RESUMEN, CABECERAS, RED, ADJUNTOS, CUERPO
- Estado: `activeTab` (useState), `pdfMode` (si URL tiene `?pdf=1` → muestra todo para export)
- Bug corregido 2026-03-09: useEffect después de return condicional rompía el estado de las tabs

---

## Comandos Rapidos

```bash
# Instalacion completa
./INSTALAR.sh

# Iniciar servicios
docker compose up -d

# Ver logs
docker compose logs -f backend
docker compose logs -f celery_worker

# Detener todo
docker compose down

# Detener y borrar volumenes (BD incluida)
docker compose down -v

# Solo backend en local (fuera de Docker)
cd backend && uvicorn app.main:app --reload --port 8000

# Solo frontend en local
cd frontend && npm run dev
```

---

## Archivos Clave por Funcionalidad

| Funcionalidad | Archivo |
|--------------|---------|
| Configuracion | `backend/app/core/config.py` |
| Modelos BD | `backend/app/models/email.py` |
| Endpoints | `backend/app/api/v1/endpoints.py` |
| Parseo correos | `backend/app/services/email_parser.py` |
| Scoring amenazas | `backend/app/services/threat_analyzer.py` |
| VirusTotal | `backend/app/services/virustotal_service.py` |
| Reputacion IP | `backend/app/services/reputation.py` |
| Shodan | `backend/app/services/shodan_service.py` |
| AlienVault OTX | `backend/app/services/otx_service.py` |
| URLScan.io | `backend/app/services/urlscan_service.py` |
| Geolocalizacion IP | `backend/app/services/ipgeo_service.py` |
| Tarea async | `backend/app/tasks/email_tasks.py` |
| Router React | `frontend/src/App.tsx` |
| Dashboard | `frontend/src/pages/Dashboard.tsx` |
| Upload UI | `frontend/src/pages/UploadPage.tsx` |
| Historial | `frontend/src/pages/AnalysesList.tsx` |
| Detalle | `frontend/src/pages/AnalysisDetail.tsx` |
| Cliente HTTP | `frontend/src/services/api.ts` |
| Tipos TS | `frontend/src/types/analysis.ts` |
