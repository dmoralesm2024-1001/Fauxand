import asyncio
import httpx
from typing import Dict, Optional
from app.core.config import settings

URLSCAN_BASE = "https://urlscan.io/api/v1"


async def scan_url_urlscan(url: str) -> Dict:
    """
    Envía una URL a URLScan.io para análisis.
    Retorna veredicto + URL del screenshot.
    """
    if not settings.URLSCAN_API_KEY:
        return {"available": False, "error": "URLScan API key no configurada"}

    try:
        headers = {
            "API-Key": settings.URLSCAN_API_KEY,
            "Content-Type": "application/json",
        }
        payload = {"url": url, "visibility": "private"}

        async with httpx.AsyncClient(timeout=15.0) as client:
            # 1. Enviar URL a escanear
            r = await client.post(f"{URLSCAN_BASE}/scan/", headers=headers, json=payload)

        if r.status_code not in (200, 201):
            return {"available": True, "error": f"URLScan HTTP {r.status_code}", "url": url}

        data = r.json()
        uuid = data.get("uuid")
        if not uuid:
            return {"available": True, "error": "UUID no recibido", "url": url}

        screenshot_url = f"https://urlscan.io/screenshots/{uuid}.png"
        scan_result_url = f"https://urlscan.io/result/{uuid}/"

        # 2. Esperar y obtener resultado (máx 40s, polling cada 5s)
        result_data = await _poll_result(uuid, max_attempts=8, delay=5)

        if result_data is None:
            # El escaneo todavía está en curso — devolver screenshot URL de todos modos
            return {
                "available": True,
                "uuid": uuid,
                "url": url,
                "screenshot_url": screenshot_url,
                "scan_url": scan_result_url,
                "pending": True,
            }

        verdicts = result_data.get("verdicts", {}).get("overall", {})
        page = result_data.get("page", {})
        task = result_data.get("task", {})

        return {
            "available": True,
            "uuid": uuid,
            "url": url,
            "screenshot_url": task.get("screenshotURL", screenshot_url),
            "scan_url": scan_result_url,
            "is_malicious": verdicts.get("malicious", False),
            "is_suspicious": verdicts.get("suspicious", False),
            "score": verdicts.get("score", 0),
            "brands": verdicts.get("brands", []),
            "page_domain": page.get("domain", ""),
            "page_title": page.get("title", ""),
            "page_ip": page.get("ip", ""),
            "page_country": page.get("country", ""),
            "categories": verdicts.get("categories", []),
            "tags": result_data.get("meta", {}).get("processors", {}).get("gsb", {}).get("data", {}).get("matches", []),
        }

    except httpx.TimeoutException:
        return {"available": True, "error": "Timeout al conectar con URLScan.io", "url": url}
    except Exception as e:
        return {"available": True, "error": str(e), "url": url}


async def _poll_result(uuid: str, max_attempts: int = 8, delay: int = 5) -> Optional[Dict]:
    """Consulta el resultado de un escaneo URLScan con reintentos."""
    async with httpx.AsyncClient(timeout=15.0) as client:
        for _ in range(max_attempts):
            await asyncio.sleep(delay)
            try:
                r = await client.get(f"{URLSCAN_BASE}/result/{uuid}/")
                if r.status_code == 200:
                    return r.json()
                if r.status_code == 404:
                    continue  # Aún no listo
            except Exception:
                continue
    return None


def should_scan_url(url: str, domains: list) -> bool:
    """
    Decide si una URL merece ser enviada a URLScan.io.
    Solo escanear URLs que tengan indicadores de riesgo.
    """
    url_lower = url.lower()

    # URL shorteners
    shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
                  'buff.ly', 'short.link', 'cutt.ly', 'rb.gy']
    if any(s in url_lower for s in shorteners):
        return True

    # URLs que apuntan a ejecutables
    if any(url_lower.endswith(e) for e in ['.exe', '.scr', '.bat', '.msi', '.ps1', '.vbs']):
        return True

    # IP directa en URL
    import re
    if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url_lower):
        return True

    # TLDs sospechosos en el dominio
    suspicious_tlds = ['.xyz', '.top', '.click', '.gq', '.ml', '.cf', '.tk',
                       '.pw', '.cc', '.su', '.icu', '.online', '.site', '.loan']
    from urllib.parse import urlparse
    try:
        domain = urlparse(url).netloc.lower()
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            return True
    except Exception:
        pass

    return False
