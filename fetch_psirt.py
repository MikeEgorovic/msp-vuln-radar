"""Day 12: early warning from vendor PSIRT advisories (before they reach CISA's list)."""
import json
import os
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

from filter_kev import find_category, load_json  # reuse Day 3's matching

# Official advisory feeds. Each vendor is treated the same way.
FEEDS = {
    "Cisco": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
    "Fortinet": "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
    "Palo Alto Networks": "https://security.paloaltonetworks.com/rss.xml",
    "SonicWall": "https://psirtapi.global.sonicwall.com/api/v1/feed/rss.xml",
}
DAYS_BACK = 14
KEV_FILE = os.path.join("data", "kev.json")
WATCHLIST_FILE = "watchlist.json"
OUTPUT_FILE = os.path.join("data", "psirt.json")

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
SEVERITY_PATTERN = re.compile(r"\b(critical|high|medium|low)\b", re.IGNORECASE)
EXPLOITED_PATTERN = re.compile(
    r"exploited in the wild|actively exploited|active exploitation|limited exploitation|ATTACKED",
    re.IGNORECASE,
)


def local_name(tag):
    """XML tags can carry a namespace like '{http://...}item'. Keep just 'item'."""
    return tag.rsplit("}", 1)[-1]


def child_text(element, name):
    for child in element:
        if local_name(child.tag) == name:
            # Atom links keep the address in an attribute rather than as text.
            return (child.text or child.get("href") or "").strip()
    return ""


def parse_date(text):
    if not text:
        return None
    try:
        parsed = parsedate_to_datetime(text)  # RSS style: "Tue, 08 Dec 2026 10:00:00 GMT"
    except (TypeError, ValueError):
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))  # ISO style
        except ValueError:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def read_feed(url):
    """Download a feed and return its items. Works for RSS 2.0, RSS 1.0 and Atom."""
    request = urllib.request.Request(url, headers={"User-Agent": "msp-vuln-radar (portfolio project)"})
    with urllib.request.urlopen(request, timeout=60) as response:
        root = ET.fromstring(response.read())
    items = []
    for element in root.iter():
        if local_name(element.tag) not in ("item", "entry"):
            continue
        items.append({
            "title": child_text(element, "title"),
            "link": child_text(element, "link"),
            "published": parse_date(
                child_text(element, "pubDate") or child_text(element, "updated")
                or child_text(element, "published") or child_text(element, "date")
            ),
            "text": child_text(element, "description") or child_text(element, "summary"),
        })
    return items


def main():
    kev_cves = {v["cveID"] for v in load_json(KEV_FILE)["vulnerabilities"]}
    watchlist = load_json(WATCHLIST_FILE)
    cutoff = datetime.now(timezone.utc) - timedelta(days=DAYS_BACK)

    advisories = []
    for vendor, url in FEEDS.items():
        try:
            items = read_feed(url)
        except Exception as error:
            # One vendor being down shouldn't stop the others.
            print(f"  {vendor}: could not read feed ({error})")
            continue

        kept = 0
        for item in items:
            if not item["published"] or item["published"] < cutoff:
                continue
            category = find_category({"vendorProject": vendor, "product": item["title"]}, watchlist)
            if not category:
                continue  # e.g. a Cisco advisory for a product MSPs don't run
            words = f"{item['title']} {item['text']}"
            cves = sorted({c.upper() for c in CVE_PATTERN.findall(words)})
            severity = SEVERITY_PATTERN.search(words)
            advisories.append({
                "vendor": vendor,
                "category": category,
                "title": item["title"],
                "link": item["link"],
                "published": item["published"].date().isoformat(),
                "cves": cves,
                "severity": severity.group(1).capitalize() if severity else "Unknown",
                "mentions_exploitation": bool(EXPLOITED_PATTERN.search(words)),
                "already_in_kev": bool(cves) and all(c in kev_cves for c in cves),
            })
            kept += 1
        print(f"  {vendor}: {len(items)} advisories in feed, {kept} recent and MSP-relevant")

    # Early warning = serious, recent, and not yet on CISA's list.
    for a in advisories:
        a["early_warning"] = not a["already_in_kev"] and (
            a["mentions_exploitation"] or a["severity"] in ("Critical", "High")
        )
    advisories.sort(key=lambda a: (a["early_warning"], a["published"]), reverse=True)

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(advisories, f, indent=2)

    warnings = [a for a in advisories if a["early_warning"]]
    print(f"\n{len(advisories)} recent MSP-relevant advisories, {len(warnings)} early warnings")
    print(f"Saved to {OUTPUT_FILE}\n")
    for a in warnings[:15]:
        flag = "EXPLOITED " if a["mentions_exploitation"] else ""
        print(f"  {a['published']}  {flag}{a['severity']:<8} {a['vendor']}: {a['title'][:80]}")


if __name__ == "__main__":
    main()