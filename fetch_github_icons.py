import json
import re
from urllib.request import Request, urlopen


GITHUB_RAW_URL = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")


def fetch_text(url: str) -> str:
    req = Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urlopen(req, timeout=20) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def extract_iocs(text: str) -> dict:
    ips = sorted(set(IP_RE.findall(text)))
    sha256 = sorted(set(SHA256_RE.findall(text)))
    md5 = sorted(set(MD5_RE.findall(text)))
    domains = sorted(
        d.lower()
        for d in set(DOMAIN_RE.findall(text))
        if not IP_RE.fullmatch(d)
    )
    return {
        "source": GITHUB_RAW_URL,
        "ips": ips,
        "domains": domains,
        "hashes": {
            "md5": md5,
            "sha256": sha256,
        },
    }


def main():
    raw_text = fetch_text(GITHUB_RAW_URL)
    data = extract_iocs(raw_text)
    with open("github_iocs.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print(
        f"Saved github_iocs.json -> IPs: {len(data['ips'])}, "
        f"Domains: {len(data['domains'])}, "
        f"MD5: {len(data['hashes']['md5'])}, "
        f"SHA256: {len(data['hashes']['sha256'])}"
    )


if __name__ == "__main__":
    main()