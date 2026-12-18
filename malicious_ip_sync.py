import json
import os
import re
from urllib.request import Request, urlopen

MALICIOUS_IP_URL = (
    "https://raw.githubusercontent.com/romainmarcoux/malicious-ip/refs/heads/main/full-300k-aa.txt"
)
CACHE_FILE = "latest_malicious_ips.json"
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def fetch_malicious_ips(limit: int = 25) -> list:
    items = []
    seen = set()
    try:
        req = Request(MALICIOUS_IP_URL, headers={"User-Agent": "Mozilla/5.0"})
        with urlopen(req, timeout=20) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="ignore").strip()
                if not line or line.startswith("#"):
                    continue
                m = IP_RE.search(line)
                if not m:
                    continue
                ip = m.group(0)
                if ip in seen:
                    continue
                seen.add(ip)
                items.append({
                    "ip": ip,
                    "source": "romainmarcoux full-300k-aa",
                    "severity": "High",
                })
                if len(items) >= limit:
                    break
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(items, f, indent=2)
        return items
    except Exception as e:
        print(f"Error fetching malicious-ip feed: {e}")
        if os.path.exists(CACHE_FILE):
            with open(CACHE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        return []


if __name__ == "__main__":
    data = fetch_malicious_ips(limit=25)
    print(f"Synced {len(data)} malicious IPs -> {CACHE_FILE}")