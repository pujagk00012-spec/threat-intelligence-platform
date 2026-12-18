from collections import Counter


def build_dashboard_context(
    feed: dict,
    q: str,
    history: list,
    result: dict | None,
    hashes: list | None = None,
    malicious_ips: list | None = None,
) -> dict:
    feed = feed or {}
    raw_items = feed.get("items") or feed.get("rows") or feed.get("data") or []
    items = [x for x in raw_items if isinstance(x, dict)]

    query = (q or "").strip().lower()
    if query:
        filtered = [
            x
            for x in items
            if query in str(x.get("ip", "")).lower()
            or query in str(x.get("domain", "")).lower()
            or query in str(x.get("country", "")).lower()
            or query in str(x.get("severity", "")).lower()
            or query in str(x.get("source", "")).lower()
        ]
    else:
        filtered = items

    total = max(len(items), 1)
    crit_count = sum(1 for x in items if str(x.get("severity", "")).lower() == "critical")
    high_count = sum(1 for x in items if str(x.get("severity", "")).lower() == "high")
    crit_pct = round((crit_count / total) * 100)
    high_pct = round((high_count / total) * 100)

    country_counts = Counter(
        (str(x.get("country") or "").strip() or "Unknown") for x in items
    ).most_common(6)
    max_country = max([c for _, c in country_counts] + [1])
    country_bars = [
        {
            "name": name,
            "count": count,
            "pct": max(14, round((count / max_country) * 100)),
        }
        for name, count in country_counts
    ]

    severe_rows = sorted(
        filtered,
        key=lambda x: (
            0
            if str(x.get("severity", "")).lower() == "critical"
            else (1 if str(x.get("severity", "")).lower() == "high" else 2)
        ),
    )[:10]

    return {
        "feed_items": severe_rows,
        "feed_total": len(items),
        "feed_synced": feed.get("synced_at", "Latest 6h"),
        "crit_pct": crit_pct,
        "high_pct": high_pct,
        "country_bars": country_bars,
        "q": q or "",
        "history": history or [],
        "result": result,
        "hash_items": (hashes or [])[:10],
        "malicious_ip_items": (malicious_ips or [])[:10],
        "csv_files": [],
        "selected_csv": "",
        "bulk_rows": [],
        "bulk_stats": {"total": 0, "high": 0, "medium": 0, "low": 0, "pending": 0},
    }


MANDIANT_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Mandiant-Style Threat Intelligence Platform</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: #0b111c;
      color: #e5edf7;
      font-family: Segoe UI, Arial, sans-serif;
    }
    .wrap {
      max-width: 1320px;
      margin: 0 auto;
      padding: 20px;
    }
    .topbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      padding: 14px 18px;
      background: #121b2b;
      border: 1px solid #24344d;
      border-radius: 6px;
    }
    .brand { font-size: 18px; font-weight: 700; letter-spacing: 0.4px; }
    .meta { color: #8fa3bf; font-size: 12px; }
    .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    input[type="text"], select {
      background: #0b111c;
      border: 1px solid #2c3e5d;
      color: #e5edf7;
      padding: 8px 10px;
      border-radius: 4px;
      font-size: 13px;
    }
    .btn {
      background: #2563eb;
      color: #fff;
      border: none;
      padding: 8px 13px;
      border-radius: 4px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
    }
    .btn.ghost {
      background: #1b283d;
      border: 1px solid #33496b;
      color: #dbe7f7;
    }
    .stats {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 12px;
      margin-top: 14px;
    }
    .stat {
      background: #121b2b;
      border: 1px solid #24344d;
      border-radius: 6px;
      padding: 14px;
    }
    .stat .num { font-size: 24px; font-weight: 700; margin-top: 4px; }
    .grid2 {
      display: grid;
      grid-template-columns: 1.4fr 1fr;
      gap: 14px;
      margin-top: 14px;
    }
    @media (max-width: 900px) { .grid2 { grid-template-columns: 1fr; } }
    .card {
      background: #121b2b;
      border: 1px solid #24344d;
      border-radius: 6px;
      padding: 14px;
      margin-top: 14px;
    }
    .grid2 .card { margin-top: 0; }
    .card-hdr {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-weight: 600;
      margin-bottom: 10px;
    }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td {
      padding: 8px 10px;
      border-bottom: 1px solid #1e2d44;
      text-align: left;
      vertical-align: top;
    }
    th { color: #9cb0cc; font-weight: 600; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
    }
    .risk-High, .sev-Critical {
      background: rgba(239, 68, 68, 0.18);
      color: #fca5a5;
      border: 1px solid rgba(239, 68, 68, 0.45);
    }
    .risk-Medium, .sev-High {
      background: rgba(245, 158, 11, 0.18);
      color: #fcd34d;
      border: 1px solid rgba(245, 158, 11, 0.45);
    }
    .risk-Low {
      background: rgba(34, 197, 94, 0.16);
      color: #86efac;
      border: 1px solid rgba(34, 197, 94, 0.4);
    }
    .risk-Pending, .sev-Pending {
      background: rgba(148, 163, 184, 0.16);
      color: #cbd5e1;
      border: 1px solid rgba(148, 163, 184, 0.35);
    }
    .bar-row { margin-bottom: 9px; }
    .bar-track {
      height: 8px;
      background: #0b111c;
      border-radius: 4px;
      overflow: hidden;
      margin-top: 4px;
    }
    .bar-fill { height: 100%; background: #3b82f6; }
    .mono { font-family: Consolas, monospace; font-size: 12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div>
        <div class="brand">SOC Threat Intelligence Dashboard</div>
        <div class="meta">Feed Sync: {{ feed_synced }} | Total Feed Rows: {{ feed_total }} | Critical: {{ crit_pct }}% | High: {{ high_pct }}%</div>
      </div>
      <div class="controls">
        <form method="GET" action="/" style="display:inline-flex;gap:6px;align-items:center;">
          <input type="text" name="q" value="{{ q }}" placeholder="Filter IP / country / risk">
          <input type="hidden" name="csv_file" value="{{ selected_csv }}">
          <button class="btn ghost" type="submit">Filter</button>
        </form>
        <form method="POST" action="/bulk/update-csv" style="display:inline-flex;gap:6px;align-items:center;">
          <select name="csv_file">
            {% for f in csv_files %}
              <option value="{{ f }}" {% if f == selected_csv %}selected{% endif %}>{{ f }}</option>
            {% endfor %}
          </select>
          <button class="btn" type="submit">Update CSV</button>
        </form>
        <form method="POST" action="/bulk/scan" style="display:inline;">
          <input type="hidden" name="csv_file" value="{{ selected_csv }}">
          <button class="btn ghost" type="submit">Run 3-Engine Bulk Scan</button>
        </form>
      </div>
    </div>

    <div class="stats">
      <div class="stat"><div class="meta">Bulk DB IPs</div><div class="num">{{ bulk_stats.total }}</div></div>
      <div class="stat"><div class="meta">High Risk (&ge;60)</div><div class="num">{{ bulk_stats.high }}</div></div>
      <div class="stat"><div class="meta">Medium Risk (25-59)</div><div class="num">{{ bulk_stats.medium }}</div></div>
      <div class="stat"><div class="meta">Low Risk (&lt;25)</div><div class="num">{{ bulk_stats.low }}</div></div>
      <div class="stat"><div class="meta">Pending Scan</div><div class="num">{{ bulk_stats.pending }}</div></div>
    </div>

    <div class="card">
      <div class="card-hdr">
        <span>C2 Bulk IP Analysis Report (SQLite &rarr; VT + AbuseIPDB + OTX)</span>
        <span class="meta">Selected CSV: {{ selected_csv }} | Exact IPv4 Only</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>IP Address</th>
            <th>Country</th>
            <th>Risk</th>
            <th>Score</th>
            <th>VirusTotal</th>
            <th>AbuseIPDB</th>
            <th>AlienVault OTX</th>
            <th>Source CSV</th>
            <th>Scanned At</th>
          </tr>
        </thead>
        <tbody>
          {% for row in bulk_rows %}
          <tr>
            <td class="mono">{{ row.ip }}</td>
            <td>{{ row.country or 'Unknown' }}</td>
            <td><span class="badge risk-{{ row.risk_level }}">{{ row.risk_level }}</span></td>
            <td>{{ row.risk_score }}</td>
            <td class="meta">{{ row.vt_status }}</td>
            <td class="meta">{{ row.abuse_status }}</td>
            <td class="meta">{{ row.otx_status }}</td>
            <td class="meta">{{ row.source_feed }}</td>
            <td class="meta">{{ row.scanned_at or row.fetched_at }}</td>
          </tr>
          {% else %}
          <tr><td colspan="9" class="meta">No C2 bulk IPs in SQLite yet. Choose a CSV file above and click Update CSV.</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>

    <div class="grid2">
      <div class="card">
        <div class="card-hdr"><span>Priority Feed Indicators</span><span class="meta">TOP 10</span></div>
        <table>
          <thead><tr><th>Indicator</th><th>Severity</th><th>Country</th></tr></thead>
          <tbody>
            {% for item in feed_items %}
            <tr>
              <td class="mono">{{ item.ip or item.domain or item.indicator }}</td>
              <td><span class="badge sev-{{ item.severity }}">{{ item.severity or 'Pending' }}</span></td>
              <td>{{ item.country or 'Unknown' }}</td>
            </tr>
            {% else %}
            <tr><td colspan="3" class="meta">No matching feed indicators.</td></tr>
            {% endfor %}
          </tbody>
        </table>
      </div>

      <div class="card">
        <div class="card-hdr"><span>Country Distribution</span><span class="meta">TOP 6</span></div>
        {% for b in country_bars %}
        <div class="bar-row">
          <div style="display:flex;justify-content:space-between;font-size:13px;">
            <span>{{ b.name }}</span>
            <span class="meta">{{ b.count }}</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:{{ b.pct }}%;"></div></div>
        </div>
        {% else %}
        <div class="meta">No country data available.</div>
        {% endfor %}
      </div>
    </div>

    <div class="card">
      <div class="card-hdr"><span>Latest Malicious SHA256 Hashes</span><span class="meta">GITHUB FEED</span></div>
      <table>
        <thead><tr><th>SHA256 Hash</th><th>Source</th></tr></thead>
        <tbody>
          {% for h in hash_items %}
          <tr>
            <td class="mono">{{ h.hash }}</td>
            <td class="meta">{{ h.source }}</td>
          </tr>
          {% else %}
          <tr><td colspan="2" class="meta">No hashes loaded (check hashes_sync.py export name).</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>

    <div class="card">
      <div class="card-hdr"><span>Malicious IP Feed (full-300k-aa)</span><span class="meta">LIVE GITHUB</span></div>
      <table>
        <thead><tr><th>IP Address</th><th>Source</th></tr></thead>
        <tbody>
          {% for item in malicious_ip_items %}
          <tr>
            <td class="mono">{{ item.ip }}</td>
            <td class="meta">{{ item.source }}</td>
          </tr>
          {% else %}
          <tr><td colspan="2" class="meta">No IPs loaded.</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""