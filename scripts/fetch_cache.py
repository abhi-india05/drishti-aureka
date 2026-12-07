#!/usr/bin/env python3
"""Optional live cache updater for CISA KEV & FIRST EPSS."""
import json
from pathlib import Path
import httpx

CACHE_DIR = Path(__file__).resolve().parent.parent / "data" / "cache"

def refresh_kev():
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    print(f"Fetching CISA KEV from {url} ...")
    r = httpx.get(url, timeout=20.0)
    r.raise_for_status()
    ids = [v["cveID"] for v in r.json().get("vulnerabilities", [])]
    (CACHE_DIR / "kev_seed.json").write_text(json.dumps(ids, indent=2))
    print(f"Saved {len(ids)} KEV CVEs.")

def refresh_epss():
    cves = [c["id"] for c in json.loads((CACHE_DIR / "cve_seed.json").read_text())]
    url = f"https://api.first.org/data/v1/epss?cve={','.join(cves)}"
    print(f"Fetching EPSS for {len(cves)} seeded CVEs ...")
    r = httpx.get(url, timeout=20.0)
    r.raise_for_status()
    scores = {row["cve"]: float(row["epss"]) for row in r.json().get("data", [])}
    existing = json.loads((CACHE_DIR / "epss_seed.json").read_text())
    existing.update(scores)
    (CACHE_DIR / "epss_seed.json").write_text(json.dumps(existing, indent=2))
    print(f"Updated EPSS scores for {len(scores)} CVEs.")

if __name__ == "__main__":
    refresh_kev()
    refresh_epss()
