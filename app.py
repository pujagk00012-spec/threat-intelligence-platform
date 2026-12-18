import os
from dotenv import load_dotenv
from flask import Flask, redirect, render_template_string, request, url_for

from c2_bulk_engine import (
    DEFAULT_CSV_FILE,
    fetch_bulk_results_from_db,
    list_c2_csv_files,
    run_bulk_scan_from_db,
    update_c2_csv_and_store,
)
from dashboard_ui import MANDIANT_HTML, build_dashboard_context

try:
    from dashboard_panels import build_three_panels
except ImportError:
    from dashboard_panals import build_three_panels

try:
    from feed_sync import fetch_c2_feed
except ImportError:
    def fetch_c2_feed():
        return {"items": [], "synced_at": "Not synced"}

try:
    from hashes_sync import fetch_malicious_hashes
except ImportError:
    def fetch_malicious_hashes(limit: int = 25):
        return []

try:
    from malicious_ip_sync import fetch_malicious_ips
except ImportError:
    def fetch_malicious_ips(limit: int = 25):
        return []

load_dotenv()

app = Flask(__name__)

SCAN_HISTORY: list[dict] = []


@app.route("/", methods=["GET"])
def home():
    q = (request.args.get("q") or "").strip()
    csv_files = list_c2_csv_files()
    selected_csv = (
        request.args.get("csv_file")
        or (csv_files[0] if csv_files else DEFAULT_CSV_FILE)
    )

    feed = fetch_c2_feed() or {}
    hashes = fetch_malicious_hashes(limit=25) or []
    malicious_ips = fetch_malicious_ips(limit=25) or []
    bulk_rows = fetch_bulk_results_from_db(limit=50)

    if q:
        ql = q.lower()
        bulk_rows = [
            r
            for r in bulk_rows
            if ql in str(r.get("ip", "")).lower()
            or ql in str(r.get("country", "")).lower()
            or ql in str(r.get("risk_level", "")).lower()
            or ql in str(r.get("source_feed", "")).lower()
        ]

    bulk_stats = {
        "total": len(bulk_rows),
        "high": sum(1 for r in bulk_rows if r.get("risk_level") == "High"),
        "medium": sum(1 for r in bulk_rows if r.get("risk_level") == "Medium"),
        "low": sum(1 for r in bulk_rows if r.get("risk_level") == "Low"),
        "pending": sum(1 for r in bulk_rows if r.get("risk_level") == "Pending"),
    }

    ctx = build_dashboard_context(
        feed,
        q,
        SCAN_HISTORY,
        None,
        hashes=hashes,
        malicious_ips=malicious_ips,
    )

    panels = build_three_panels(bulk_rows, q=q, hashes_from_sync=hashes)
    ctx["bulk_rows"] = panels["bulk_rows"]
    ctx["feed_items"] = panels["feed_items"]
    ctx["feed_total"] = panels["feed_total"]
    ctx["country_bars"] = panels["country_bars"]
    ctx["hash_items"] = panels["hash_items"]

    ctx["csv_files"] = csv_files
    ctx["selected_csv"] = selected_csv
    ctx["bulk_stats"] = bulk_stats

    return render_template_string(MANDIANT_HTML, **ctx)


@app.route("/bulk/update-csv", methods=["POST"])
def bulk_update_csv():
    chosen_csv = request.form.get("csv_file", DEFAULT_CSV_FILE)
    update_c2_csv_and_store(csv_file=chosen_csv, limit=50)
    return redirect(url_for("home", csv_file=chosen_csv))


@app.route("/bulk/scan", methods=["POST"])
def bulk_scan():
    chosen_csv = request.form.get("csv_file", DEFAULT_CSV_FILE)
    run_bulk_scan_from_db(batch_limit=20)
    return redirect(url_for("home", csv_file=chosen_csv))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=os.getenv("FLASK_DEBUG") == "1")