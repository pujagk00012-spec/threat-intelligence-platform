import json
import os
import sqlite3
from collections import Counter
import requests

DB_PATH = "threats.db"


def _risk_to_severity(risk_level: str) -> str:
    lvl = (risk_level or "").strip().lower()
    if lvl == "high":
        return "Critical"
    if lvl == "medium":
        return "High"
    if lvl == "low":
        return "Low"
    return "Pending"


def lookup_countries_batch(ips: list[str]) -> dict[str, str]:
    countries: dict[str, str] = {}
    cleaned = [ip.strip() for ip in (ips or []) if ip and ip.strip()]
    if not cleaned:
        return countries

    for i in range(0, len(cleaned), 100):
        chunk = cleaned[i : i + 100]
        try:
            resp = requests.post(
                "http://ip-api.com/batch?fields=query,country",
                json=chunk,
                timeout=10,
            )
            if resp.status_code == 200:
                for row in resp.json():
                    q = (row.get("query") or "").strip()
                    c = (row.get("country") or "").strip()
                    if q and c:
                        countries[q] = c
        except Exception:
            continue
    return countries


def backfill_db_countries(limit: int = 100) -> int:
    if not os.path.exists(DB_PATH):
        return 0
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cols = {
            r[1]
            for r in conn.execute("PRAGMA table_info(c2_bulk_ips)").fetchall()
        }
        if "country" not in cols:
            conn.execute(
                "ALTER TABLE c2_bulk_ips ADD COLUMN country TEXT DEFAULT 'Unknown'"
            )
            conn.commit()

        rows = conn.execute(
            """
            SELECT id, ip FROM c2_bulk_ips
            WHERE country IS NULL OR country = '' OR country = 'Unknown'
            ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        if not rows:
            return 0

        geo_map = lookup_countries_batch([r["ip"] for r in rows])
        updated = 0
        for r in rows:
            country = geo_map.get(r["ip"])
            if country:
                conn.execute(
                    "UPDATE c2_bulk_ips SET country = ? WHERE id = ?",
                    (country, r["id"]),
                )
                updated += 1
        conn.commit()
        return updated
    finally:
        conn.close()


def _load_local_hashes(limit: int = 25) -> list[dict]:
    results: list[dict] = []

    for fname in ("hashes.json", "malicious_hashes.json"):
        if os.path.exists(fname):
            try:
                with open(fname, "r", encoding="utf-8") as f:
                    data = json.load(f)
                items = data.get("items") if isinstance(data, dict) else data
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict) and item.get("hash"):
                            results.append(
                                {
                                    "hash": str(item["hash"]).strip(),
                                    "source": str(item.get("source") or fname).strip(),
                                }
                            )
                        elif isinstance(item, str) and len(item.strip()) >= 32:
                            results.append({"hash": item.strip(), "source": fname})
            except Exception:
                pass

    if not results and os.path.exists(DB_PATH):
        conn = sqlite3.connect(DB_PATH)
        try:
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%hash%'"
                ).fetchall()
            ]
            for tbl in tables:
                cols = [
                    r[1] for r in conn.execute(f"PRAGMA table_info({tbl})").fetchall()
                ]
                h_col = next(
                    (c for c in cols if "hash" in c.lower() or "sha" in c.lower()),
                    None,
                )
                s_col = next((c for c in cols if "source" in c.lower()), None)
                if h_col:
                    query = (
                        f"SELECT {h_col}{', ' + s_col if s_col else ''} "
                        f"FROM {tbl} LIMIT ?"
                    )
                    for row in conn.execute(query, (limit,)).fetchall():
                        h_val = str(row[0] or "").strip()
                        if h_val:
                            results.append(
                                {
                                    "hash": h_val,
                                    "source": str(
                                        row[1] if len(row) > 1 and row[1] else tbl
                                    ),
                                }
                            )
                    if results:
                        break
        except Exception:
            pass
        finally:
            conn.close()

    return results[:limit]


def build_three_panels(
    bulk_rows: list[dict],
    q: str = "",
    hashes_from_sync: list | None = None,
) -> dict:
    backfill_db_countries(limit=50)

    country_lookup: dict[str, str] = {}
    if os.path.exists(DB_PATH):
        conn = sqlite3.connect(DB_PATH)
        try:
            cols = {
                r[1]
                for r in conn.execute("PRAGMA table_info(c2_bulk_ips)").fetchall()
            }
            if "country" in cols:
                for ip, country in conn.execute(
                    "SELECT ip, country FROM c2_bulk_ips"
                ).fetchall():
                    country_lookup[ip] = country or "Unknown"
        except Exception:
            pass
        finally:
            conn.close()

    enriched_rows = []
    for r in bulk_rows or []:
        row = dict(r)
        row["country"] = (
            row.get("country")
            or country_lookup.get(row.get("ip", ""), "Unknown")
        )
        enriched_rows.append(row)

    ql = (q or "").strip().lower()
    indicators = []
    for r in enriched_rows:
        item = {
            "ip": r.get("ip", ""),
            "severity": _risk_to_severity(r.get("risk_level", "")),
            "country": r.get("country") or "Unknown",
            "source": r.get("source_feed") or "C2 CSV",
        }
        if not ql or any(ql in str(v).lower() for v in item.values()):
            indicators.append(item)

    indicators.sort(
        key=lambda x: (
            0
            if x["severity"] == "Critical"
            else (1 if x["severity"] == "High" else 2)
        )
    )
    priority_items = indicators[:10]

    counts = Counter(
        (r.get("country") or "").strip() or "Unknown" for r in enriched_rows
    ).most_common(6)
    max_c = max([c for _, c in counts] + [1])
    country_bars = [
        {
            "name": name,
            "count": cnt,
            "pct": max(14, round((cnt / max_c) * 100)),
        }
        for name, cnt in counts
    ]

    hash_items = []
    for h in hashes_from_sync or []:
        if isinstance(h, dict) and h.get("hash"):
            hash_items.append(
                {
                    "hash": str(h["hash"]).strip(),
                    "source": str(h.get("source") or "GitHub Feed").strip(),
                }
            )
        elif isinstance(h, str) and len(h.strip()) >= 32:
            hash_items.append({"hash": h.strip(), "source": "GitHub Feed"})

    if not hash_items:
        hash_items = _load_local_hashes(limit=25)

    return {
        "bulk_rows": enriched_rows,
        "feed_items": priority_items,
        "feed_total": len(enriched_rows),
        "country_bars": country_bars,
        "hash_items": hash_items[:10],
    }