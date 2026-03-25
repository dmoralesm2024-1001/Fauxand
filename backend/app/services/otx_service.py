import httpx
from typing import Dict
from app.core.config import settings

OTX_BASE = "https://otx.alienvault.com/api/v1/indicators"


def _otx_headers() -> Dict:
    headers = {"Accept": "application/json"}
    if settings.OTX_API_KEY:
        headers["X-OTX-API-KEY"] = settings.OTX_API_KEY
    return headers


async def check_ip_otx(ip: str) -> Dict:
    """Verifica reputación de IP en AlienVault OTX."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(
                f"{OTX_BASE}/IPv4/{ip}/general",
                headers=_otx_headers(),
            )
        if r.status_code != 200:
            return {"available": False}

        data = r.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        pulses = data.get("pulse_info", {}).get("pulses", [])

        threat_names = list({
            p.get("name", "") for p in pulses[:5] if p.get("name")
        })

        return {
            "available": True,
            "pulse_count": pulse_count,
            "is_known_threat": pulse_count > 0,
            "threat_names": threat_names,
            "country": data.get("country_code", ""),
            "asn": data.get("asn", ""),
        }
    except Exception:
        return {"available": False}


async def check_domain_otx(domain: str) -> Dict:
    """Verifica reputación de dominio en AlienVault OTX."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(
                f"{OTX_BASE}/domain/{domain}/general",
                headers=_otx_headers(),
            )
        if r.status_code != 200:
            return {"available": False}

        data = r.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        pulses = data.get("pulse_info", {}).get("pulses", [])

        threat_names = list({
            p.get("name", "") for p in pulses[:5] if p.get("name")
        })

        return {
            "available": True,
            "pulse_count": pulse_count,
            # Umbral ≥ 5 pulses para dominios: threshold > 0 genera demasiados falsos
            # positivos en dominios legítimos (purl.org, CDNs, etc.) que aparecen en
            # pulses de OTX porque actores maliciosos los usaron como redirectores.
            "is_known_threat": pulse_count >= 5,
            "threat_names": threat_names,
        }
    except Exception:
        return {"available": False}


async def check_hash_otx(sha256: str) -> Dict:
    """Verifica hash de archivo en AlienVault OTX."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            r = await client.get(
                f"{OTX_BASE}/file/{sha256}/general",
                headers=_otx_headers(),
            )
        if r.status_code != 200:
            return {"available": False}

        data = r.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        pulses = data.get("pulse_info", {}).get("pulses", [])

        threat_names = list({
            p.get("name", "") for p in pulses[:5] if p.get("name")
        })

        return {
            "available": True,
            "pulse_count": pulse_count,
            "is_known_threat": pulse_count > 0,
            "threat_names": threat_names,
        }
    except Exception:
        return {"available": False}
