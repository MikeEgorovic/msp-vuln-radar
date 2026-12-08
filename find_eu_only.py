import json
import os
from datetime import datetime

from filter_kev import find_category, load_json  # reuse Day 3's matching code

KEV_FILE = os.path.join("data", "kev.json")
EUVD_FILE = os.path.join("data", "euvd_exploited.json")
WATCHLIST_FILE = "watchlist.json"
OUTPUT_FILE = os.path.join("data", "eu_only.json")


def parse_date(text):
    """EUVD dates look like 'Oct 16, 2026, 2:15:00 PM'. Turn them into real dates."""
    try:
        return datetime.strptime(text, "%b %d, %Y, %I:%M:%S %p")
    except (TypeError, ValueError):
        return datetime.min  # unknown dates sort to the bottom


def names(item, key, field):
    """Pull vendor or product names out of EUVD's nested lists."""
    return [entry[field]["name"] for entry in item.get(key) or [] if entry.get(field)]


def main():
    kev = load_json(KEV_FILE)
    euvd = load_json(EUVD_FILE)
    watchlist = load_json(WATCHLIST_FILE)

    cisa_cves = {v["cveID"] for v in kev["vulnerabilities"]}

    eu_only = []
    for item in euvd:
        cves = [a for a in (item.get("aliases") or "").split() if a.startswith("CVE-")]
        if any(cve in cisa_cves for cve in cves):
            continue  # CISA already has it, so it's not EU-only

        vendors = names(item, "enisaIdVendor", "vendor")
        products = names(item, "enisaIdProduct", "product") or [""]
        for vendor in vendors:
            for product in products:
                category = find_category(
                    {"vendorProject": vendor, "product": product}, watchlist
                )
                if category:
                    break
            if category:
                break
        else:
            continue  # not an MSP product

        eu_only.append({
            "euvd_id": item["id"],
            "cveID": cves[0] if cves else None,
            "vendor": vendor,
            "product": product,
            "category": category,
            "eu_exploited_since": item.get("exploitedSince"),
            "epss": item.get("epss"),
            "description": item.get("description"),
        })

    eu_only.sort(key=lambda v: parse_date(v["eu_exploited_since"]), reverse=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(eu_only, f, indent=2)

    print(f"CISA KEV: {len(cisa_cves)} | EUVD exploited: {len(euvd)}")
    print(f"MSP vulnerabilities exploited per EU sources but NOT in CISA KEV: {len(eu_only)}")
    print(f"Saved to {OUTPUT_FILE}\n")

    if not eu_only:
        print("None right now: for MSP products, CISA's list covers everything the EU flags.")
    for v in eu_only[:15]:
        print(f"  {v['eu_exploited_since'] or 'date unknown'}  {v['euvd_id']}  "
              f"{v['cveID'] or '(no CVE)'}  {v['vendor']} {v['product']}")


if __name__ == "__main__":
    main()