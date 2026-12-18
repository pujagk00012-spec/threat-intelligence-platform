import csv
import io
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from urllib.request import Request, urlopen
import requests

DB_PATH = "threats.db"
LOCAL_CSV_PATH = "c2_latest.csv"
DEFAULT_CSV_FILE = "2026-12-18.csv"

GITHUB_CONTENTS_API = (
    "https://api.github.com/repos/criminalip/C2-Daily-Feed/contents"
)
RAW_BASE_URL = (
    "https://raw.githubusercontent.com/criminalip/C2-Daily-Feed/main"
)

IP_EXACT_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def is_valid_ipv4(ip: str) -> bool:
    value = (ip or "").strip()
    if "/" in value or not IP_EXACT_RE.match(value):
        return False
    parts = value.split(".")
    return all(0 <= int(part) <= 255 for part in parts)


def init_bulk_tables() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS c2_bulk_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT UNIQUE NOT NULL,
            country TEXT DEFAULT 'Unknown',
            source_feed TEXT,
            fetched_at TEXT,
            risk_level TEXT DEFAULT 'Pending',
            risk_score INTEGER DEFAULT 0,
            vt_status TEXT DEFAULT 'Pending',
            abuse_status TEXT DEFAULT 'Pending',
            otx_status TEXT DEFAULT 'Pending',
            report_json TEXT,
            scanned_at TEXT
        )
        """
    )
    cols = {
        row[1] for row in conn.execute("PRAGMA table_info(c2_bulk_ips)").fetchall()
    }
    if "country" not in cols:
        conn.execute(
            "ALTER TABLE c2_bulk_ips ADD COLUMN country TEXT DEFAULT 'Unknown'"
        )
    conn.commit()
    conn.close()


def list_c2_csv_files() -> list[str]:
    headers = {
        "User-Agent": "Mozilla/5.0",
        "Accept": "application/vnd.github+json",
    }
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        req = Request(GITHUB_CONTENTS_API, headers=headers)
        with urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        files = [
            item.get("name", "")
            for item in data
            if isinstance(item, dict) and str(item.get("name", "")).endswith(".csv")
        ]
        files.sort(reverse=True)
        if files:
            return files
    except Exception:
        pass

    return [DEFAULT_CSV_FILE, "2026-12-17.csv", "2026-12-16.csv"]


def _lookup_countries_batch(ips: list[str]) -> dict[str, str]:
    countries: dict[str, str] = {}
    if not ips:
        return countries
    for i in range(0, len(ips), 100):
        chunk = ips[i : i + 100]
        try:
            resp = requests.post(
                "http://ip-api.com/batch?fields=query,country",
                json=chunk,
                timeout=10,
            )
            if resp.status_code == 200:
                for entry in resp.json():
                    q = (entry.get("query") or "").strip()
                    c = (entry.get("country") or "").strip()
                    if q and c:
                        countries[q] = c
        except Exception:
            continue
    return countries


def update_c2_csv_and_store(
    csv_file: str = DEFAULT_CSV_FILE, limit: int = 50
) -> dict:
    init_bulk_tables()

    safe_name = os.path.basename((csv_file or DEFAULT_CSV_FILE).strip())
    if not safe_name.endswith(".csv"):
        safe_name = DEFAULT_CSV_FILE

    csv_url = f"{RAW_BASE_URL}/{safe_name}"
    req = Request(csv_url, headers={"User-Agent": "Mozilla/5.0"})
    with urlopen(req, timeout=25) as resp:
        raw_text = resp.read().decode("utf-8", errors="ignore")

    with open(LOCAL_CSV_PATH, "w", encoding="utf-8") as f:
        f.write(raw_text)

    records: list[tuple[str, str]] = []
    seen: set[str] = set()

    reader = csv.DictReader(io.StringIO(raw_text))
    for row in reader:
        lower_row = {
            str(k).strip().lower(): v for k, v in row.items() if k is not None
        }
        candidate = str(
            lower_row.get("ip")
            or lower_row.get("ip_address")
            or next(iter(row.values()), "")
            or ""
        ).strip()
        if ":" in candidate and candidate.count(".") == 3:
            candidate = candidate.split(":", 1)[0].strip()
        if is_valid_ipv4(candidate) and candidate not in seen:
            seen.add(candidate)
            country = str(
                lower_row.get("country")
                or lower_row.get("country_name")
                or lower_row.get("cc")
                or ""
            ).strip()
            records.append((candidate, country))
            if len(records) >= limit:
                break

    missing_ips = [ip for ip, c in records if not c]
    geo_map = _lookup_countries_batch(missing_ips)

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    conn = sqlite3.connect(DB_PATH)
    inserted = 0
    for ip, country in records:
        final_country = country or geo_map.get(ip) or "Unknown"
        cur = conn.execute(
            """
            INSERT OR IGNORE INTO c2_bulk_ips (ip, country, source_feed, fetched_at)
            VALUES (?, ?, ?, ?)
            """,
            (ip, final_country, csv_url, now_str),
        )
        if cur.rowcount == 0:
            conn.execute(
                """
                UPDATE c2_bulk_ips
                SET country = CASE
                    WHEN country IS NULL OR country = '' OR country = 'Unknown' THEN ?
                    ELSE country
                END
                WHERE ip = ?
                """,
                (final_country, ip),
            )
        inserted += cur.rowcount
    conn.commit()
    conn.close()

    return {
        "csv_file": safe_name,
        "source_feed": csv_url,
        "downloaded_ips": len(records),
        "new_in_db": inserted,
        "synced_at": now_str,
    }


def check_vt_ip(ip: str) -> tuple[str, int]:
    key = os.getenv("VT_API_KEY", "").strip()
    if not key:
        return "Missing Key", 0
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": key},
            timeout=12,
        )
        if resp.status_code != 200:
            return f"HTTP {resp.status_code}", 0
        stats = (
            resp.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        pts = min(40, mal * 10 + susp * 5)
        return f"Malicious: {mal}, Susp: {susp}", pts
    except Exception as exc:
        return f"Error: {type(exc).__name__}", 0


def check_abuseipdb(ip: str) -> tuple[str, int]:
    key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not key:
        return "Missing Key", 0
    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=12,
        )
        if resp.status_code != 200:
            return f"HTTP {resp.status_code}", 0
        data = resp.json().get("data", {})
        score = int(data.get("abuseConfidenceScore", 0))
        pts = round((score / 100) * 35)
        return f"Confidence: {score}%", pts
    except Exception as exc:
        return f"Error: {type(exc).__name__}", 0


def check_otx_ip(ip: str) -> tuple[str, int]:
    key = os.getenv("OTX_API_KEY", "").strip()
    if not key:
        return "Missing Key", 0
    try:
        resp = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
            headers={"X-OTX-API-KEY": key},
            timeout=12,
        )
        if resp.status_code != 200:
            return f"HTTP {resp.status_code}", 0
        pulses = int(resp.json().get("pulse_info", {}).get("count", 0))
        pts = min(25, pulses * 5)
        return f"Pulses: {pulses}", pts
    except Exception as exc:
        return f"Error: {type(exc).__name__}", 0


def classify_risk(score: int) -> str:
    if score >= 60:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def run_bulk_scan_from_db(batch_limit: int = 20) -> int:
    init_bulk_tables()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        """
        SELECT id, ip, country FROM c2_bulk_ips
        WHERE risk_level = 'Pending'
        ORDER BY id DESC
        LIMIT ?
        """,
        (batch_limit,),
    ).fetchall()

    missing_geo = [
        r["ip"] for r in rows if not r["country"] or r["country"] == "Unknown"
    ]
    geo_map = _lookup_countries_batch(missing_geo)

    scanned = 0
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    for row in rows:
        ip = row["ip"]
        if not is_valid_ipv4(ip):
            continue

        country = (
            row["country"]
            if (row["country"] and row["country"] != "Unknown")
            else geo_map.get(ip, "Unknown")
        )
        vt_msg, vt_pts = check_vt_ip(ip)
        ab_msg, ab_pts = check_abuseipdb(ip)
        otx_msg, otx_pts = check_otx_ip(ip)

        total_score = min(100, vt_pts + ab_pts + otx_pts)
        risk = classify_risk(total_score)
        report = {
            "ip": ip,
            "country": country,
            "risk_level": risk,
            "risk_score": total_score,
            "engines": {
                "virustotal": vt_msg,
                "abuseipdb": ab_msg,
                "alienvault_otx": otx_msg,
            },
            "scanned_at": now_str,
        }

        conn.execute(
            """
            UPDATE c2_bulk_ips
            SET country = ?,
                risk_level = ?,
                risk_score = ?,
                vt_status = ?,
                abuse_status = ?,
                otx_status = ?,
                report_json = ?,
                scanned_at = ?
            WHERE id = ?
            """,
            (
                country,
                risk,
                total_score,
                vt_msg,
                ab_msg,
                otx_msg,
                json.dumps(report),
                now_str,
                row["id"],
            ),
        )
        scanned += 1

    conn.commit()
    conn.close()
    return scanned


def fetch_bulk_results_from_db(limit: int = 50) -> list[dict]:
    init_bulk_tables()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM c2_bulk_ips ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]