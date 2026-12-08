import json
import os
import urllib.request

INPUT_FILE = os.path.join("data", "msp_kev.json")
OUTPUT_FILE = os.path.join("data", "msp_kev_epss.json")
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
BATCH_SIZE = 80  # the API accepts a limited number of CVEs per request


def fetch_epss(cve_ids):
    """Ask FIRST for the EPSS scores of a list of CVEs. Returns {cve: data}."""
    url = EPSS_URL + ",".join(cve_ids)
    request = urllib.request.Request(
        url, headers={"User-Agent": "msp-vuln-radar (portfolio project)"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        result = json.load(response)
    return {row["cve"]: row for row in result["data"]}


def main():
    with open(INPUT_FILE, encoding="utf-8") as f:
        vulns = json.load(f)

    cve_ids = [v["cveID"] for v in vulns]
    scores = {}
    for start in range(0, len(cve_ids), BATCH_SIZE):
        batch = cve_ids[start:start + BATCH_SIZE]
        print(f"Fetching EPSS for CVEs {start + 1} to {start + len(batch)}...")
        scores.update(fetch_epss(batch))

    for v in vulns:
        row = scores.get(v["cveID"])
        # EPSS gives numbers as text, so turn them into real numbers.
        v["epss"] = float(row["epss"]) if row else None
        v["epss_percentile"] = float(row["percentile"]) if row else None

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(vulns, f, indent=2)

    scored = [v for v in vulns if v["epss"] is not None]
    print(f"\nGot EPSS scores for {len(scored)} of {len(vulns)} vulnerabilities")
    print(f"Saved to {OUTPUT_FILE}")

    top = sorted(scored, key=lambda v: v["epss"], reverse=True)[:10]
    print("\nTop 10 most likely to be exploited in the next 30 days:")
    for v in top:
        print(f"  {v['epss']:.2%}  {v['cveID']}  {v['vendorProject']} {v['product']}")


if __name__ == "__main__":
    main()