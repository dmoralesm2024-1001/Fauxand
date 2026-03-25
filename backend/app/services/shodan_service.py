import os
import httpx

SHODAN_API_KEY = os.getenv("SHODAN_API_KEY")

async def check_ip_shodan(ip: str):
    if not SHODAN_API_KEY:
        return {"error": "Shodan API key not configured"}

    url = f"https://api.shodan.io/shodan/host/{ip}?key={SHODAN_API_KEY}"

    async with httpx.AsyncClient() as client:
        response = await client.get(url)

        if response.status_code != 200:
            return {"error": "Shodan lookup failed"}

        data = response.json()

        return {
            "ip":           data.get("ip_str"),
            "org":          data.get("org"),
            "isp":          data.get("isp"),
            "os":           data.get("os"),
            "ports":        data.get("ports"),
            "vulns":        list(data.get("vulns", {}).keys()) if data.get("vulns") else [],
            "lat":          data.get("latitude"),
            "lon":          data.get("longitude"),
            "country":      data.get("country_name"),
            "country_code": data.get("country_code"),
            "city":         data.get("city"),
            "region":       data.get("region_code"),
        }
