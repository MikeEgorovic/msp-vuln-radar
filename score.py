import json
import os
from datetime import date, datetime

CISA_FILE = os.path.join("data", "msp_kev_eu.json")
EU_ONLY_FILE = os.path.join("data", "eu_only.json")
OUTPUT_FILE = os.path.join("data", "scored.json")

# How much each MSP category matters. A hacked remote management tool
# reaches every customer at once, and backups are what ransomware goes for.
CATEGORY_POINTS = {
    "Remote management": 15,
    "Backup": 15,
    "Firewalls": 15,
    "VPNs": 10,
}


def recency_points(added):
    """Newer additions matter more: up to 30 points."""
    days = (date.today() - added).days
    if days <= 30:
        return 30
    if days <= 90:
        return 20
    if days <= 365:
        return 10
    return 0


def score(v):
    """Add up the points and keep the breakdown so anyone can check the maths."""
    parts = {
        "epss": round((v["epss"] or 0) * 35),  # up to 35 points
        "recency": recency_points(v["added"]),  # up to 30 points
        "category": CATEGORY_POINTS.get(v["category"], 0),  # up to 15 points
        "ransomware": 10 if v["ransomware"] == "Known" else 0,  # 10 points
        "eu_only": 10 if v["source"] == "EU only" else 0,  # 10 points
    }
    v["score_parts"] = parts
    v["score"] = min(100, sum(parts.values()))


def load_cisa():
    with open(CISA_FILE, encoding="utf-8") as f:
        rows = json.load(f)
    return [{
        "cveID": r["cveID"],
        "euvd_id": r.get("euvd_id"),
        "vendor": r["vendorProject"],
        "product": r["product"],
        "category": r["category"],
        "added": date.fromisoformat(r["dateAdded"]),
        "epss": r.get("epss"),
        "ransomware": r.get("knownRansomwareCampaignUse"),
        "description": r.get("shortDescription"),
        "source": "CISA + EU" if r.get("eu_exploited") else "CISA",
    } for r in rows]


def load_eu_only():
    with open(EU_ONLY_FILE, encoding="utf-8") as f:
        rows = json.load(f)
    result = []
    for r in rows:
        try:
            added = datetime.strptime(r["eu_exploited_since"], "%b %d, %Y, %I:%M:%S %p").date()
        except (TypeError, ValueError):
            added = date(2000, 1, 1)  # unknown date counts as old
        result.append({
            "cveID": r["cveID"],
            "euvd_id": r["euvd_id"],
            "vendor": r["vendor"],
            "product": r["product"],
            "category": r["category"],
            "added": added,
            # EUVD gives EPSS as a percentage (1.18 means 1.18%), so divide by 100.
            "epss": r["epss"] / 100 if r.get("epss") is not None else None,
            "ransomware": "Unknown",
            "description": r.get("description"),
            "source": "EU only",
        })
    return result


def main():
    vulns = load_cisa() + load_eu_only()
    for v in vulns:
        score(v)
    vulns.sort(key=lambda v: v["score"], reverse=True)

    for v in vulns:
        v["added"] = v["added"].isoformat()  # dates must be text to save as JSON
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(vulns, f, indent=2)

    print(f"Scored {len(vulns)} vulnerabilities. Saved to {OUTPUT_FILE}\n")
    print("Score  EPSS Rec Cat Ran EU   Added       Vulnerability")
    for v in vulns[:15]:
        p = v["score_parts"]
        print(f"  {v['score']:>3}  {p['epss']:>4} {p['recency']:>3} {p['category']:>3} "
              f"{p['ransomware']:>3} {p['eu_only']:>3}   {v['added']}  "
              f"{v['cveID'] or v['euvd_id']}  {v['vendor']} {v['product']}")


if __name__ == "__main__":
    main()