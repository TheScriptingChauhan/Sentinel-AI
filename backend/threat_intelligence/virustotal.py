import os
import requests
from dotenv import load_dotenv

load_dotenv()

def check_ip(ip):
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return {
            "IP Address": ip,
            "Country": "N/A (Set VIRUSTOTAL_API_KEY in .env)",
            "AS Owner": "N/A",
            "Reputation": 0,
            "Malicious": 0,
            "Suspicious": 0,
            "Harmless": 0,
            "Note": "Add VIRUSTOTAL_API_KEY to your .env file for live VirusTotal intelligence"
        }

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": api_key}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code != 200:
            return {
                "IP Address": ip,
                "Country": "Error",
                "AS Owner": f"HTTP {response.status_code}",
                "Reputation": 0,
                "Malicious": 0,
                "Suspicious": 0,
                "Harmless": 0,
                "Error": response.json().get("error", {}).get("message", "API Request Failed")
            }

        res_data = response.json()
        data = res_data.get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})

        return {
            "IP Address": ip,
            "Country": data.get("country", "Unknown"),
            "AS Owner": data.get("as_owner", "Unknown"),
            "Reputation": data.get("reputation", 0),
            "Malicious": stats.get("malicious", 0),
            "Suspicious": stats.get("suspicious", 0),
            "Harmless": stats.get("harmless", 0)
        }
    except Exception as e:
        return {
            "IP Address": ip,
            "Country": "Error",
            "AS Owner": str(e),
            "Reputation": 0,
            "Malicious": 0,
            "Suspicious": 0,
            "Harmless": 0
        }