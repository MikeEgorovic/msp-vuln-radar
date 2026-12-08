import json
import os
import time
import urllib.parse
import urllib.request

INPUT_FILE = os.path.join("data", "msp_kev_epss.json")
OUTPUT_FILE = os.path.join("data", "msp_kev_eu.json")
EUVD_FILE = os.path.join("data", "euvd_exploited.json")
BASE_URL = "https://euvdservices.enisa.europa.eu/api/"
# ENISA's API is new and has used two names for its search, so we try both.
SEARCH_PATHS = ["search", "vulnerabilities"]
PAGE_SIZE = 100
MAX_PAGES = 60  # safety stop so the script can never loop forever


def get_json(url):
    # ENISA blocks requests that don't say who they are, so we set a User-Agent.
    request = urllib.request.Request(
        url, headers={"User-Agent": "msp-vuln-radar (portfolio project)"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def fetch_page(path, page):
    params = urllib.parse.urlencode(
        {"exploited": "true", "page": page, "size": PAGE_SIZE}
    )
    return get_json(f"{BASE_URL}{path}?{params}")


def download_euvd_exploited():
    """Download every vulnerability EUVD marks as exploited."""
    for path in SEARCH_PATHS:
        try:
            first = fetch_page(path, 0)
            break
        except Exception as error:
            print(f"  /{path} failed: {error}")
    else:
        raise SystemExit("Could not reach the EUVD API.")

    items = first["items"]
    total = first.get("total", len(items))
    print(f"EUVD lists {total} exploited vulnerabilities. Downloading...")

    page = 1
    while len(items) < total and page < MAX_PAGES:
        time.sleep(0.5)  # be polite to ENISA's server
        batch = fetch_page(path, page)["items"]
        if not batch:
            break
        items.extend(batch)
        page += 1
    print(f"Downloaded {len(items)}")
    return items


def index_by_cve(items):
    """EUVD uses its own IDs, so look up the CVE IDs listed in 'aliases'."""
    by_cve = {}
    for item in items:
        for alias in (item.get("aliases") or "").split():
            if alias.startswith("CVE-"):
                by_cve[alias] = item
    return by_cve


def main():
    with open(INPUT_FILE, encoding="utf-8") as f:
        vulns = json.load(f)

    euvd_items = download_euvd_exploited()
    with open(EUVD_FILE, "w", encoding="utf-8") as f:
        json.dump(euvd_items, f, indent=2)

    eu = index_by_cve(euvd_items)
    for v in vulns:
        match = eu.get(v["cveID"])
        v["eu_exploited"] = match is not None
        v["euvd_id"] = match["id"] if match else None
        v["eu_exploited_since"] = match.get("exploitedSince") if match else None

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(vulns, f, indent=2)

    flagged = [v for v in vulns if v["eu_exploited"]]
    print(f"\n{len(flagged)} of {len(vulns)} MSP vulnerabilities are also flagged as exploited by EU sources")
    print(f"Saved to {OUTPUT_FILE}")

    newest = sorted(flagged, key=lambda v: v["dateAdded"], reverse=True)[:10]
    print("\nTen newest flagged by both CISA and the EU:")
    for v in newest:
        print(f"  {v['dateAdded']}  {v['cveID']}  {v['euvd_id']}  {v['vendorProject']} {v['product']}")


if __name__ == "__main__":
    main()