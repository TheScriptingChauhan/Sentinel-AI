import os
import requests
from dotenv import load_dotenv

load_dotenv()

def check_ip(ip):
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        return {
            "IP Address": ip,
            "Abuse Score": 0,
            "Country": "N/A (Set ABUSEIPDB_API_KEY in .env)",
            "ISP": "N/A",
            "Domain": "N/A",
            "Total Reports": 0,
            "Note": "Add ABUSEIPDB_API_KEY to your .env file for live AbuseIPDB intelligence"
        }

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        if response.status_code != 200:
            return {
                "IP Address": ip,
                "Abuse Score": 0,
                "Country": "Error",
                "ISP": f"HTTP {response.status_code}",
                "Domain": "Error",
                "Total Reports": 0,
                "Error": response.json().get("errors", [{}])[0].get("detail", "API Error")
            }

        data = response.json().get("data", {})
        return {
            "IP Address": data.get("ipAddress", ip),
            "Abuse Score": data.get("abuseConfidenceScore", 0),
            "Country": data.get("countryCode", "Unknown"),
            "ISP": data.get("isp", "Unknown"),
            "Domain": data.get("domain", "Unknown"),
            "Total Reports": data.get("totalReports", 0)
        }
    except Exception as e:
        return {
            "IP Address": ip,
            "Abuse Score": 0,
            "Country": "Error",
            "ISP": str(e),
            "Domain": "Error",
            "Total Reports": 0
        }