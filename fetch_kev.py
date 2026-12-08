import json
import os
import urllib.request

# CISA's official feed, plus CISA's own GitHub copy as a backup
SOURCES = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
OUTPUT_FILE = os.path.join("data", "kev.json")


def download_kev():
    for url in SOURCES:
        try:
            print(f"Trying {url}")
            request = urllib.request.Request(
                url, headers={"User-Agent": "msp-vuln-radar (portfolio project)"}
            )
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)
        except Exception as error:
            print(f"  Failed: {error}")
    raise SystemExit("Could not download the KEV catalog from any source.")


def main():
    kev = download_kev()

    os.makedirs("data", exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(kev, f, indent=2)

    vulns = kev["vulnerabilities"]
    print(f"\nCatalog version: {kev['catalogVersion']}")
    print(f"Known exploited vulnerabilities: {len(vulns)}")
    print(f"Saved to {OUTPUT_FILE}")

    newest = sorted(vulns, key=lambda v: v["dateAdded"], reverse=True)[:5]
    print("\nFive most recently added:")
    for v in newest:
        print(f"  {v['dateAdded']}  {v['cveID']}  {v['vendorProject']} {v['product']}")


if __name__ == "__main__":
    main()
