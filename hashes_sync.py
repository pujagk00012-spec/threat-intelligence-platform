import json
import re
from urllib.request import Request, urlopen

HASH_SOURCES = [
    (
        "SHA256 (ac - latest)",
        "https://raw.githubusercontent.com/amitambekar510/Malicious-Hash-Threat-List/main/hashes/sha256/malicious_SHA256_hashes_ac.txt",
    ),
    (
        "SHA256 (ab)",
        "https://raw.githubusercontent.com/amitambekar510/Malicious-Hash-Threat-List/main/hashes/sha256/malicious_SHA256_hashes_ab.txt",
    ),
    (
        "SHA256 (aa)",
        "https://raw.githubusercontent.com/amitambekar510/Malicious-Hash-Threat-List/main/hashes/sha256/malicious_SHA256_hashes_aa.txt",
    ),
]

SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
CACHE_FILE = "latest_hashes.json"


def fetch_latest_hashes(limit: int = 15) -> list:
    hashes = []
    seen = set()
    for label, url in HASH_SOURCES:
        if len(hashes) >= limit:
            break
        try:
            req = Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urlopen(req, timeout=20) as resp:
                text = resp.read().decode("utf-8", errors="ignore")
            for line in text.splitlines():
                m = SHA256_RE.search(line)
                if not m:
                    continue
                h = m.group(0).lower()
                if h in seen:
                    continue
                seen.add(h)
                hashes.append({"hash": h, "type": "SHA256", "source": label})
                if len(hashes) >= limit:
                    break
        except Exception as e:
            print(f"Error fetching {label}: {e}")

    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(hashes, f, indent=2)
    return hashes


if __name__ == "__main__":
    data = fetch_latest_hashes(limit=15)
    print(f"Synced {len(data)} SHA256 hashes -> {CACHE_FILE}")