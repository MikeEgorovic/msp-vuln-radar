import json
import os

KEV_FILE = os.path.join("data", "kev.json")
WATCHLIST_FILE = "watchlist.json"
OUTPUT_FILE = os.path.join("data", "msp_kev.json")


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def find_category(vuln, watchlist):
    """Return the watchlist category this vulnerability belongs to, or None."""
    vendor = vuln["vendorProject"].lower()
    product = vuln["product"].lower()
    for category, rules in watchlist.items():
        for rule in rules:
            if rule["vendor"].lower() not in vendor:
                continue
            # Some vendors (like Cisco) make lots of things, so the rule
            # can also list product words that must appear.
            products = rule.get("products")
            if products and not any(p.lower() in product for p in products):
                continue
            return category
    return None


def main():
    kev = load_json(KEV_FILE)
    watchlist = load_json(WATCHLIST_FILE)

    matches = []
    for vuln in kev["vulnerabilities"]:
        category = find_category(vuln, watchlist)
        if category:
            vuln["category"] = category
            matches.append(vuln)

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(matches, f, indent=2)

    print(f"Checked {len(kev['vulnerabilities'])} vulnerabilities")
    print(f"Found {len(matches)} in MSP products. Saved to {OUTPUT_FILE}\n")

    for category in watchlist:
        count = sum(1 for v in matches if v["category"] == category)
        print(f"  {category}: {count}")

    newest = sorted(matches, key=lambda v: v["dateAdded"], reverse=True)[:10]
    print("\nTen most recent MSP-relevant additions:")
    for v in newest:
        print(f"  {v['dateAdded']}  {v['cveID']}  {v['vendorProject']} {v['product']}")


if __name__ == "__main__":
    main()