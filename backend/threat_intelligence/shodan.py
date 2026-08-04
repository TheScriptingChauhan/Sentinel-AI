import os
import requests
from dotenv import load_dotenv

load_dotenv()

def check_ip(ip):
    api_key = os.getenv("SHODAN_API_KEY")
    if not api_key:
        return {
            "IP Address": ip,
            "Organization": "N/A (Set SHODAN_API_KEY in .env)",
            "Operating System": "N/A",
            "Country": "N/A",
            "Open Ports": [],
            "Note": "Add SHODAN_API_KEY to your .env file for live Shodan intelligence"
        }

    url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"

    try:
        response = requests.get(url, timeout=10)
        if response.status_code != 200:
            return {
                "IP Address": ip,
                "Organization": f"HTTP {response.status_code}",
                "Operating System": "Error",
                "Country": "Error",
                "Open Ports": [],
                "Error": response.json().get("error", "Shodan Request Failed")
            }

        data = response.json()
        return {
            "IP Address": data.get("ip_str", ip),
            "Organization": data.get("org", "Unknown"),
            "Operating System": data.get("os", "Unknown"),
            "Country": data.get("country_name", "Unknown"),
            "Open Ports": data.get("ports", [])
        }
    except Exception as e:
        return {
            "IP Address": ip,
            "Organization": str(e),
            "Operating System": "Error",
            "Country": "Error",
            "Open Ports": []
        }