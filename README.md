# Threat Intelligence Platform

Flask-based Cyber Threat Intelligence (CTI) web application for C2 IPv4 feed ingestion, SQLite persistence (`threats.db`), JSON feed caching, multi-engine risk scoring (VirusTotal, AbuseIPDB, AlienVault OTX), and a dark SOC dashboard.

## Setup
1. Install dependencies (`flask`, `python-dotenv`, etc.).
2. Add API keys in a local `.env` file (do not commit `.env`).
3. Run `python app.py` and open `http://127.0.0.1:5000`.
