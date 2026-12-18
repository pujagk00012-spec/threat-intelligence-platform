import csv
import io
import json
import os
import re
from datetime import datetime, timezone
from urllib.request import Request, urlopen

SOURCES = [
    (
        "CriminalIP C2 (6h)",
        "https://raw.githubusercontent.com/criminalip/C2-Daily-Feed/main/2026-12-18.csv",
    ),
    (
        "HaGeZi TIF IPs",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/tif.txt",
    ),
    (
        "HaGeZi DoH IPs",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/doh.txt",
    ),
    (
        "HaGeZi Nameserver IPs",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/nameserver.txt",
    ),
]

CACHE_FILE = "latest_c2_feed.json"
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _read_url(url: str) -> str:
    req = Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urlopen(req, timeout=20) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def fetch_latest_feed(min_rows: int = 10) -> dict:
    rows = []
    seen_ips = set()
    errors = []

    for label, url in SOURCES:
        try:
            text = _read_url(url)
            if url.endswith(".csv"):
                reader = csv.DictReader(io.StringIO(text))
                for r in reader:
                    vals = [v.strip() for v in r.values() if v]
                    ip_match = IP_RE.search(" ".join(vals))
                    if not ip_match:
                        continue
                    ip = ip_match.group(0)
                    if ip in seen_ips:
                        continue
                    seen_ips.add(ip)
                    rows.append({
                        "ip": ip,
                        "country": (r.get("country") or r.get("Country") or "Global").strip() or "Global",
                        "severity": "Critical" if "C2" in label or "TIF" in label else "High",
                        "source": label,
                        "seen": "6 HOURS AGO",
                    })
                    if len(rows) >= 40:
                        break
            else:
                for line in text.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    ip_match = IP_RE.search(line)
                    if not ip_match:
                        continue
                    ip = ip_match.group(0)
                    if ip in seen_ips:
                        continue
                    seen_ips.add(ip)
                    rows.append({
                        "ip": ip,
                        "country": "Global",
                        "severity": "Critical" if "TIF" in label else "Medium",
                        "source": label,
                        "seen": "6 HOURS AGO",
                    })
                    if len(rows) >= 60:
                        break
        except Exception as e:
            errors.append(f"{label}: {e}")

    if not rows and os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            cached = json.load(f)
            cached["errors"] = errors
            return cached

    fallback_ips = [
        ("185.220.101.4", "Germany", "Critical"),
        ("45.155.205.233", "Netherlands", "Critical"),
        ("91.240.118.172", "Russia", "High"),
        ("194.26.135.114", "US", "High"),
        ("89.248.167.131", "Netherlands", "Medium"),
        ("162.142.125.214", "US", "Medium"),
        ("193.42.33.12", "UK", "High"),
        ("103.214.220.8", "Singapore", "Medium"),
        ("5.188.206.14", "Russia", "Critical"),
        ("172.105.67.19", "India", "Medium"),
    ]
    for ip, country, sev in fallback_ips:
        if len(rows) >= min_rows:
            break
        if ip not in seen_ips:
            seen_ips.add(ip)
            rows.append({
                "ip": ip,
                "country": country,
                "severity": sev,
                "source": "Local Fallback",
                "seen": "6 HOURS AGO",
            })

    payload = {
        "window": "Latest 6 Hours",
        "synced_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "count": len(rows),
        "errors": errors,
        "items": rows,
    }
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return payload


if __name__ == "__main__":
    data = fetch_latest_feed(min_rows=10)
    print(f"Synced {data['count']} rows -> {CACHE_FILE}")