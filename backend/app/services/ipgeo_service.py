import httpx
from typing import Dict


async def get_ip_geo(ip: str) -> Dict:
    """
    Geolocaliza una IP usando ipwho.is (gratuito, sin API key, HTTPS).
    Límite: ~10,000 requests/día en plan gratuito.
    """
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.get(f"https://ipwho.is/{ip}")

        if r.status_code != 200:
            return {}

        data = r.json()
        if not data.get("success"):
            return {}

        conn = data.get("connection", {})
        return {
            "country": data.get("country"),
            "country_code": data.get("country_code"),
            "region": data.get("region"),
            "city": data.get("city"),
            "org": conn.get("org"),
            "isp": conn.get("isp"),
            "asn": str(conn.get("asn", "")),
            "lat": data.get("latitude"),
            "lon": data.get("longitude"),
            "is_proxy": False,
            "is_hosting": False,
        }
    except Exception:
        return {}
