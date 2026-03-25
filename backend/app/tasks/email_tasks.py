import os
import hashlib
import time
import asyncio
import json
import redis as redis_sync
from urllib.parse import urlparse as _urlparse
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.pool import NullPool
from app.tasks.celery_app import celery_app
from app.services.email_parser import EmailParser
from app.services.reputation import check_ip_reputation
from app.services.shodan_service import check_ip_shodan
from app.services.virustotal_service import check_file_hash_vt, check_url_vt
from app.services.urlscan_service import scan_url_urlscan, should_scan_url
from app.services.otx_service import check_ip_otx, check_domain_otx, check_hash_otx
from app.services.ipgeo_service import get_ip_geo
from app.services.threat_analyzer import ThreatAnalyzer
from app.services.spell_service import analyze_email_spelling
from app.models.email import EmailAnalysis, AnalysisStatus
from app.core.config import settings

# ── Pasos de análisis para timeline en vivo ────────────────────────────────
_STEP_NAMES = [
    "Parseando correo",
    "Calculando hash",
    "Extrayendo campos básicos",
    "Extrayendo IPs, URLs, dominios",
    "Analizando headers",
    "Procesando adjuntos",
    "VirusTotal + OTX adjuntos",
    "Reputación de IPs (Shodan, AbuseIPDB, OTX)",
    "OTX para dominios",
    "VirusTotal para URLs",
    "URLScan.io capturas",
    "Análisis ortográfico",
    "Análisis de amenazas final",
]

_redis_sync_client: 'redis_sync.Redis | None' = None

def _get_redis_sync() -> 'redis_sync.Redis':
    global _redis_sync_client
    if _redis_sync_client is None:
        _redis_sync_client = redis_sync.from_url(settings.REDIS_URL, decode_responses=True)
    return _redis_sync_client

def _update_progress(analysis_id: int, step: int, completed: list[int]):
    try:
        name = _STEP_NAMES[step] if step < len(_STEP_NAMES) else ""
        key = f"analysis:{analysis_id}:progress"
        _get_redis_sync().setex(key, 3600, json.dumps({
            "current_step": step,
            "step_name": name,
            "steps_completed": completed,
            "total_steps": len(_STEP_NAMES),
        }))
    except Exception:
        pass  # Don't fail analysis if Redis is unavailable

# ── Whitelist de dominios de infraestructura legítima conocida ─────────────
# Estos dominios NO se chequean contra OTX: son servicios públicos, CDNs,
# namespaces de estándares web, etc. que aparecen frecuentemente en emails
# legítimos y pueden tener pulses en OTX por haber sido usados como redirectores.
_TRUSTED_DOMAINS = {
    # Estándares web y namespaces
    'purl.org', 'w3.org', 'schema.org', 'dublincore.org', 'xmlns.com',
    'ietf.org', 'rfc-editor.org', 'ogp.me',
    # Microsoft
    'microsoft.com', 'office.com', 'microsoftonline.com', 'outlook.com',
    'live.com', 'hotmail.com', 'azure.com', 'azurewebsites.net',
    'windows.net', 'sharepoint.com', 'onedrive.com', 'office365.com',
    # Google
    'google.com', 'googleapis.com', 'googleusercontent.com', 'gstatic.com',
    'gmail.com', 'youtube.com', 'ytimg.com', 'ggpht.com',
    'googletagmanager.com', 'google-analytics.com', 'doubleclick.net',
    # Amazon / AWS
    'amazon.com', 'amazonaws.com', 'cloudfront.net', 'awsstatic.com',
    # CDNs conocidos
    'jsdelivr.net', 'unpkg.com', 'cdnjs.cloudflare.com', 'cloudflare.com',
    'fastly.net', 'akamai.net', 'akamaihd.net', 'bootstrapcdn.com',
    'jquery.com', 'jquery.org',
    # Plataformas dev / contenido
    'github.com', 'githubusercontent.com', 'gitlab.com',
    'wordpress.com', 'wordpress.org', 'gravatar.com',
    # Redes sociales
    'linkedin.com', 'twitter.com', 'x.com', 'facebook.com',
    'instagram.com', 'whatsapp.com',
    # Email marketing legítimo
    'mailchimp.com', 'list-manage.com', 'constantcontact.com',
    'sendgrid.net', 'sendgrid.com', 'mailgun.org', 'mailgun.net',
    'salesforce.com', 'hubspot.com', 'hubspotlinks.com',
    'eloqua.com', 'marketo.com', 'mandrillapp.com',
    # Seguridad / inteligencia (no son amenazas)
    'virustotal.com', 'abuseipdb.com', 'shodan.io', 'urlscan.io',
}


def _is_trusted_domain(domain: str) -> bool:
    """True si el dominio (o su dominio padre) está en la whitelist."""
    d = domain.lower().split(':')[0]  # quitar puerto si lo hay
    if d in _TRUSTED_DOMAINS:
        return True
    parts = d.split('.')
    for i in range(1, len(parts) - 1):
        parent = '.'.join(parts[i:])
        if parent in _TRUSTED_DOMAINS:
            return True
    return False


def _url_hostname(url: str) -> str:
    """Extrae el hostname de una URL para verificación de dominio."""
    try:
        return _urlparse(url).hostname or ''
    except Exception:
        return ''


@celery_app.task(name="analyze_email")
def analyze_email_task(analysis_id: int, file_path: str, filename: str):
    async def _run():
        start = time.time()
        # NullPool: cada tarea crea conexiones frescas sin reutilizar el pool
        # del event loop anterior (evita RuntimeError: Event loop is closed)
        _engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
        _Session = async_sessionmaker(_engine, class_=AsyncSession, expire_on_commit=False)
        async with _Session() as db:
            analysis = None
            try:
                analysis = await db.get(EmailAnalysis, analysis_id)
                if not analysis:
                    return

                analysis.status = AnalysisStatus.PROCESSING
                await db.commit()
                completed_steps: list[int] = []

                # Fetch active VT key from DB
                try:
                    _vt_result = await db.execute(
                        __import__('sqlalchemy', fromlist=['text']).text(
                            "SELECT api_key_1, api_key_2, active_slot FROM api_configs WHERE service_key='virustotal' LIMIT 1"
                        )
                    )
                    _vt_row = _vt_result.fetchone()
                    if _vt_row:
                        vt_key = (
                            _vt_row.api_key_2
                            if _vt_row.active_slot == 2 and _vt_row.api_key_2
                            else _vt_row.api_key_1
                        ) or settings.VIRUSTOTAL_API_KEY or ""
                    else:
                        vt_key = settings.VIRUSTOTAL_API_KEY or ""
                except Exception:
                    vt_key = settings.VIRUSTOTAL_API_KEY or ""

                # ── 1. PARSEAR CORREO ──────────────────────────────────────
                _update_progress(analysis_id, 0, completed_steps)
                ext = os.path.splitext(filename)[1].lower()
                if ext == '.eml':
                    data = EmailParser.parse_eml(file_path)
                elif ext == '.msg':
                    data = EmailParser.parse_msg(file_path)
                else:
                    raise ValueError(f"Tipo no soportado: {ext}")
                completed_steps.append(0)

                # ── 2. HASH DEL ARCHIVO ────────────────────────────────────
                _update_progress(analysis_id, 1, completed_steps)
                with open(file_path, 'rb') as f:
                    analysis.file_hash = hashlib.sha256(f.read()).hexdigest()
                completed_steps.append(1)

                # ── 3. CAMPOS BÁSICOS ──────────────────────────────────────
                _update_progress(analysis_id, 2, completed_steps)
                analysis.subject = (data.get('subject') or '')[:500]
                analysis.sender = (data.get('sender') or '')[:255]
                analysis.recipient = data.get('to', '')
                analysis.body_text = data.get('body_text', '')
                analysis.body_html = data.get('body_html', '')
                analysis.headers_raw = str(data.get('headers', {}))[:5000]

                # Fecha real del correo (del header Date)
                raw_date_str = (data.get('headers') or {}).get('Date', '')
                if raw_date_str:
                    try:
                        from email.utils import parsedate_to_datetime
                        analysis.date_sent = parsedate_to_datetime(raw_date_str)
                    except Exception:
                        pass

                signature = data.get('signature', '')
                completed_steps.append(2)

                # ── 4. IPs, URLs, DOMINIOS ─────────────────────────────────
                _update_progress(analysis_id, 3, completed_steps)
                headers = data.get('headers', {})
                src_ips, dst_ips = EmailParser.extract_ips(headers)
                all_text = f"{analysis.body_text} {analysis.body_html}"
                urls = EmailParser.extract_urls(all_text)
                domains = EmailParser.extract_domains(urls)

                # Filtrar dominios de infraestructura legítima de la lista almacenada
                # para no mostrarlos como "dominios sospechosos" en la UI
                filtered_domains = [d for d in domains if not _is_trusted_domain(d)]

                analysis.source_ips = src_ips
                analysis.destination_ips = dst_ips
                analysis.urls = urls[:50]
                analysis.domains = filtered_domains[:30]
                analysis.spf_result = EmailParser.check_auth(headers, 'spf')
                analysis.dkim_result = EmailParser.check_auth(headers, 'dkim')
                analysis.dmarc_result = EmailParser.check_auth(headers, 'dmarc')
                completed_steps.append(3)

                # ── 5. ANÁLISIS DE HEADERS ─────────────────────────────────
                _update_progress(analysis_id, 4, completed_steps)
                header_analysis = EmailParser.extract_header_info(headers, analysis.sender or '')
                analysis.header_analysis = header_analysis
                completed_steps.append(4)

                # ── 6. ADJUNTOS ────────────────────────────────────────────
                _update_progress(analysis_id, 5, completed_steps)
                atts = data.get('attachments', [])
                analysis.has_attachments = len(atts) > 0
                analysis.attachment_count = len(atts)
                completed_steps.append(5)

                # ── 7. VIRUSTOTAL + OTX para adjuntos ─────────────────────
                _update_progress(analysis_id, 6, completed_steps)
                for att in atts:
                    sha256 = att.get('hash')
                    if sha256:
                        vt_result = await check_file_hash_vt(sha256, api_key=vt_key)
                        att['virustotal'] = vt_result

                        # OTX por hash
                        otx_result = await check_hash_otx(sha256)
                        if otx_result.get('available'):
                            att['otx'] = otx_result

                    # Verificar URLs embebidas en PDFs contra VirusTotal
                    pdf_urls = att.get('forensics', {}).get('pdf_analysis', {}).get('pdf_urls', [])
                    if pdf_urls:
                        pdf_url_vt: dict = {}
                        for pdf_url in pdf_urls[:2]:  # max 2 URLs por PDF
                            try:
                                vt = await check_url_vt(pdf_url, api_key=vt_key)
                                if vt.get('available'):
                                    pdf_url_vt[pdf_url] = vt
                            except Exception:
                                pass
                        if pdf_url_vt:
                            att['pdf_url_vt'] = pdf_url_vt

                    # Verificar archivos internos de ZIPs contra VirusTotal
                    for zf in att.get('zip_contents', []):
                        zf_hash = zf.get('hash')
                        if zf_hash and (zf.get('is_suspicious') or zf.get('detected_as')):
                            try:
                                zf_vt = await check_file_hash_vt(zf_hash, api_key=vt_key)
                                if zf_vt.get('available'):
                                    zf['virustotal'] = zf_vt
                            except Exception:
                                pass

                analysis.attachments_info = atts
                completed_steps.append(6)

                # ── 8. REPUTACIÓN DE IPs (AbuseIPDB + Shodan + ip-api + OTX) ─
                _update_progress(analysis_id, 7, completed_steps)
                ip_rep = {}
                for ip in src_ips[:3]:
                    abuse_data = await check_ip_reputation(ip)
                    shodan_data = await check_ip_shodan(ip)

                    # Geolocalización via ipwho.is (gratuito, sin key, siempre activo)
                    geo_data = await get_ip_geo(ip)
                    if geo_data:
                        if not abuse_data.get('country'):
                            abuse_data['country'] = geo_data.get('country_code') or geo_data.get('country')
                        if not abuse_data.get('isp'):
                            abuse_data['isp'] = geo_data.get('isp') or geo_data.get('org')
                        if not abuse_data.get('city'):
                            abuse_data['city'] = geo_data.get('city')
                        abuse_data['region']     = geo_data.get('region')
                        abuse_data['org']        = geo_data.get('org')
                        abuse_data['lat']        = geo_data.get('lat')
                        abuse_data['lon']        = geo_data.get('lon')
                        abuse_data['is_proxy']   = geo_data.get('is_proxy', False)
                        abuse_data['is_hosting'] = geo_data.get('is_hosting', False)

                    # OTX por IP
                    otx_ip = await check_ip_otx(ip)
                    if otx_ip.get('available'):
                        abuse_data['otx'] = otx_ip

                    ip_rep[ip] = {
                        **abuse_data,
                        'shodan': shodan_data,
                    }

                analysis.ip_reputation = ip_rep
                first_rep = list(ip_rep.values())[0] if ip_rep else None
                completed_steps.append(7)

                # ── 9. OTX para dominios (solo no confiables) ─────────────
                _update_progress(analysis_id, 8, completed_steps)
                domain_otx = {}
                for domain in domains[:10]:
                    # Saltar dominios de infraestructura legítima conocida
                    if _is_trusted_domain(domain):
                        continue
                    # Saltar dominios que son solo referencias de namespace XML
                    # (p.ej. purl.org/dc/elements que llegan en xmlns:dc="..." del HTML)
                    otx_d = await check_domain_otx(domain)
                    if otx_d.get('available') and otx_d.get('is_known_threat'):
                        domain_otx[domain] = otx_d
                completed_steps.append(8)

                # ── 10. VIRUSTOTAL para URLs (prioritarias + todas no confiables) ──
                _update_progress(analysis_id, 9, completed_steps)
                _SHORTENERS = {
                    'bit.ly', 'bitly.com', 'tinyurl.com', 't.co', 'ow.ly',
                    'goo.gl', 'rb.gy', 'is.gd', 'short.link', 'cutt.ly',
                    'tiny.cc', 'shorte.st', 'adf.ly', 'clck.ru',
                }
                priority_urls = [
                    u for u in urls[:15]
                    if any(u.lower().endswith(e) for e in ['.exe', '.scr', '.bat', '.zip', '.msi', '.ps1'])
                    or any(sh in _url_hostname(u) for sh in _SHORTENERS)
                ]
                other_urls = [
                    u for u in urls[:15]
                    if u not in priority_urls and not _is_trusted_domain(_url_hostname(u))
                ]
                urls_to_check_vt = (priority_urls + other_urls)[:5]  # max 5 llamadas VT
                url_vt_results = {}
                for url in urls_to_check_vt:
                    try:
                        vt = await check_url_vt(url, api_key=vt_key)
                        url_vt_results[url] = vt
                        # Detectar redirección: si VT devuelve un final_url diferente
                        final_url = vt.get('final_url', url)
                        if final_url and final_url != url:
                            vt['redirect_detected'] = True
                            vt['redirect_url'] = final_url
                    except Exception:
                        pass
                if url_vt_results:
                    analysis.domain_reputation = {**url_vt_results, **domain_otx}
                elif domain_otx:
                    analysis.domain_reputation = domain_otx
                completed_steps.append(9)

                # ── 11. URLSCAN.IO para URLs de riesgo ─────────────────────
                _update_progress(analysis_id, 10, completed_steps)
                url_screenshots = {}
                urls_to_scan = [
                    u for u in urls[:10]
                    if should_scan_url(u, domains)
                ]
                for url in urls_to_scan[:3]:  # Max 3 scans por email
                    scan_result = await scan_url_urlscan(url)
                    if scan_result.get('available') and not scan_result.get('error'):
                        url_screenshots[url] = scan_result

                if url_screenshots:
                    analysis.url_screenshots = url_screenshots
                completed_steps.append(10)

                # ── 12. ANÁLISIS ORTOGRÁFICO ───────────────────────────────
                _update_progress(analysis_id, 11, completed_steps)
                spell_result = analyze_email_spelling(
                    subject=analysis.subject or '',
                    body_text=analysis.body_text or '',
                    body_html=analysis.body_html or '',
                    attachments=atts,
                )
                analysis.spelling_analysis = spell_result
                completed_steps.append(11)

                # ── 13. ANÁLISIS DE AMENAZAS ───────────────────────────────
                _update_progress(analysis_id, 12, completed_steps)
                threat_type, score, verdict, indicators, subtype, recommendations = ThreatAnalyzer.analyze(
                    analysis.subject or '',
                    analysis.body_text or '',
                    analysis.body_html or '',
                    analysis.sender or '',
                    urls,
                    domains,
                    atts,
                    first_rep,
                    analysis.spf_result,
                    analysis.dkim_result,
                    analysis.dmarc_result,
                    signature,
                    header_analysis,
                    spelling_score=spell_result.get('spelling_score', 0) if spell_result.get('available') else 0,
                )

                # ── 13. GUARDAR RESULTADOS ─────────────────────────────────
                analysis.threat_type = threat_type
                analysis.threat_score = score
                analysis.threat_subtype = subtype
                analysis.verdict_reason = verdict
                analysis.confidence_score = score
                analysis.recommendations = recommendations

                analysis.phishing_indicators = {
                    'score': indicators.get('phishing', 0),
                    'subject_analysis': indicators.get('subject_analysis', {}),
                    'sender_analysis': indicators.get('sender_analysis', {}),
                    'signature_analysis': indicators.get('signature_analysis', {}),
                    'body_analysis': indicators.get('body_analysis', {}),
                    'header_findings': indicators.get('header_findings', []),
                    'typosquatting_findings': indicators.get('typosquatting_findings', []),
                    'is_newsletter': indicators.get('is_newsletter', False),
                    'ransomware_findings': indicators.get('ransomware_findings', []),
                }
                analysis.malware_indicators = {
                    'score': indicators.get('malware', 0),
                    'ransomware_score': indicators.get('ransomware', 0),
                    'ransomware_findings': indicators.get('ransomware_findings', []),
                }
                analysis.spam_indicators = {
                    'score': indicators.get('spam', 0),
                    'spam_findings': indicators.get('spam_findings', []),
                }

                analysis.status = AnalysisStatus.COMPLETED
                analysis.processing_time = time.time() - start

                await db.commit()

                try:
                    os.remove(file_path)
                except Exception:
                    pass

            except Exception as e:
                if analysis:
                    analysis.status = AnalysisStatus.FAILED
                    analysis.verdict_reason = f"Error en análisis: {str(e)}"
                    await db.commit()

        await _engine.dispose()

    asyncio.run(_run())
