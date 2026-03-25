import os
import httpx
from typing import Dict, Optional

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
VT_BASE = "https://www.virustotal.com/api/v3"
HEADERS = {"x-apikey": VIRUSTOTAL_API_KEY}


async def check_file_hash_vt(sha256: str, api_key: Optional[str] = None) -> Dict:
    """Consulta VirusTotal por el hash SHA256 de un archivo.
    Si api_key se provee y no es vacío, lo usa. Si no, cae back al VIRUSTOTAL_API_KEY del env.
    """
    effective_key = api_key if api_key else VIRUSTOTAL_API_KEY
    if not effective_key:
        return {"error": "VirusTotal API key no configurada", "available": False}

    try:
        headers = {"x-apikey": effective_key}
        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(f"{VT_BASE}/files/{sha256}", headers=headers)

        if r.status_code == 404:
            return {"available": True, "found": False, "message": "Hash no encontrado en VirusTotal"}

        if r.status_code != 200:
            return {"available": True, "found": False, "error": f"VT HTTP {r.status_code}"}

        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + harmless + undetected

        # Obtener nombres de motores que detectaron como malicioso
        results = data.get("last_analysis_results", {})
        detected_by = [
            engine for engine, res in results.items()
            if res.get("category") in ("malicious", "suspicious")
        ][:10]  # Limitar a 10

        return {
            "available": True,
            "found": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": total,
            "detected_by": detected_by,
            "is_malicious": malicious > 0,
            "threat_names": list({
                res.get("result") for res in results.values()
                if res.get("category") == "malicious" and res.get("result")
            })[:5],
            "type_description": data.get("type_description", ""),
            "meaningful_name": data.get("meaningful_name", ""),
        }

    except httpx.TimeoutException:
        return {"available": True, "found": False, "error": "Timeout al consultar VirusTotal"}
    except Exception as e:
        return {"available": True, "found": False, "error": str(e)}


async def check_url_vt(url: str, api_key: Optional[str] = None) -> Dict:
    """Consulta VirusTotal para una URL.
    Si api_key se provee y no es vacío, lo usa. Si no, cae back al VIRUSTOTAL_API_KEY del env.
    """
    effective_key = api_key if api_key else VIRUSTOTAL_API_KEY
    if not effective_key:
        return {"error": "VirusTotal API key no configurada", "available": False}

    try:
        import base64
        # VT API v3 usa URL ID: base64 sin padding de la URL
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        headers = {"x-apikey": effective_key}

        async with httpx.AsyncClient(timeout=15.0) as client:
            r = await client.get(f"{VT_BASE}/urls/{url_id}", headers=headers)

        if r.status_code == 404:
            return {"available": True, "found": False, "url": url}

        if r.status_code != 200:
            return {"available": True, "found": False, "error": f"VT HTTP {r.status_code}", "url": url}

        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        return {
            "available": True,
            "found": True,
            "url": url,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": stats.get("harmless", 0),
            "is_malicious": malicious > 0,
            "categories": data.get("categories", {}),
            "final_url": data.get("last_final_url", url),
        }

    except httpx.TimeoutException:
        return {"available": True, "found": False, "error": "Timeout", "url": url}
    except Exception as e:
        return {"available": True, "found": False, "error": str(e), "url": url}
