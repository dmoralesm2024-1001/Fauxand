import httpx
from typing import Dict
from app.core.config import settings


async def check_ip_reputation(ip: str) -> Dict:
    data = {
        'ip_address': ip,
        'abuse_score': 0,
        'is_malicious': False,
        'is_vpn': False,
        'is_tor': False,
        'country': None,
        'isp': None
    }
    
    if settings.ABUSEIPDB_API_KEY:
        try:
            async with httpx.AsyncClient() as client:
                r = await client.get(
                    'https://api.abuseipdb.com/api/v2/check',
                    headers={'Key': settings.ABUSEIPDB_API_KEY, 'Accept': 'application/json'},
                    params={'ipAddress': ip, 'maxAgeInDays': '90'},
                    timeout=10.0
                )
                if r.status_code == 200:
                    d = r.json().get('data', {})
                    data['abuse_score'] = d.get('abuseConfidenceScore', 0)
                    data['country'] = d.get('countryCode')
                    data['isp'] = d.get('isp')
                    data['is_tor'] = d.get('isTor', False)
                    if data['abuse_score'] > 75:
                        data['is_malicious'] = True
        except:
            pass
    
    return data
