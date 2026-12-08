import json
import os
from datetime import date, datetime, timezone
from html import escape

from score import CATEGORY_POINTS  # show the real weightings on the page

INPUT_FILE = os.path.join("data", "scored.json")
OUTPUT_DIR = "docs"
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "index.html")
TOP_N = 25


def score_colour(score):
    if score >= 70:
        return "#d93025"  # red
    if score >= 50:
        return "#f29900"  # amber
    return "#5f6368"  # grey


def links(v):
    """Link each vulnerability to NVD (US) and EUVD (EU) where we have IDs."""
    parts = []
    if v.get("cveID"):
        parts.append(f'<a href="https://nvd.nist.gov/vuln/detail/{escape(v["cveID"])}">{escape(v["cveID"])}</a>')
    if v.get("euvd_id"):
        parts.append(f'<a href="https://euvd.enisa.europa.eu/vulnerability/{escape(v["euvd_id"])}">{escape(v["euvd_id"])}</a>')
    return "<br>".join(parts)


def row(v):
    p = v["score_parts"]
    breakdown = (f"EPSS {p['epss']} + recency {p['recency']} + category {p['category']}"
                 f" + ransomware {p['ransomware']} + EU-only {p['eu_only']}")
    return f"""<tr>
  <td><span class="score" style="background:{score_colour(v['score'])}" title="{breakdown}">{v['score']}</span></td>
  <td>{links(v)}</td>
  <td><strong>{escape(v['vendor'])}</strong><br>{escape(v['product'])}</td>
  <td>{escape(v['category'])}</td>
  <td>{escape(v['added'])}</td>
  <td>{escape(v['source'])}</td>
</tr>"""


def table(vulns):
    head = "<tr><th>Score</th><th>ID</th><th>Product</th><th>Category</th><th>Added</th><th>Source</th></tr>"
    return f"<table>{head}{''.join(row(v) for v in vulns)}</table>"


def main():
    with open(INPUT_FILE, encoding="utf-8") as f:
        vulns = json.load(f)

    today = date.today()
    recent = [v for v in vulns if (today - date.fromisoformat(v["added"])).days <= 30]
    eu_only = [v for v in vulns if v["source"] == "EU only"]
    categories = sorted({v["category"] for v in vulns})
    by_category = "".join(
        f'<div class="card"><div class="num">{sum(v["category"] == c for v in vulns)}</div>{escape(c)}</div>'
        for c in categories
    )
    weights = ", ".join(f"{escape(c)} {pts}" for c, pts in CATEGORY_POINTS.items())
    updated = datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MSP Stack Vulnerability Radar</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; color: #202124; background: #f8f9fa; }}
  header {{ background: #0b1f33; color: white; padding: 32px 24px; }}
  header h1 {{ margin: 0 0 8px; font-size: 28px; }}
  header p {{ margin: 0; opacity: .85; }}
  main {{ max-width: 1100px; margin: 0 auto; padding: 24px; }}
  h2 {{ margin-top: 40px; }}
  .cards {{ display: flex; flex-wrap: wrap; gap: 12px; }}
  .card {{ background: white; border-radius: 8px; padding: 16px 20px; min-width: 140px; box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
  .num {{ font-size: 30px; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; background: white; box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #e8eaed; vertical-align: top; font-size: 14px; }}
  th {{ background: #f1f3f4; }}
  td:nth-child(2), td:nth-child(5) {{ white-space: nowrap; }}
  .score {{ display: inline-block; min-width: 36px; text-align: center; color: white; font-weight: 700; border-radius: 4px; padding: 4px 6px; cursor: help; }}
  a {{ color: #1a73e8; }}
  .note {{ background: white; border-left: 4px solid #1a73e8; padding: 12px 16px; }}
  footer {{ color: #5f6368; font-size: 13px; padding: 24px; text-align: center; }}
</style>
</head>
<body>
<header>
  <h1>MSP Stack Vulnerability Radar</h1>
  <p>Exploited vulnerabilities in the tools MSPs run: remote management, firewalls, VPNs and backup. Updated {updated}.</p>
</header>
<main>
  <div class="cards">
    <div class="card"><div class="num">{len(vulns)}</div>exploited vulnerabilities tracked</div>
    <div class="card"><div class="num">{len(recent)}</div>added in the last 30 days</div>
    <div class="card"><div class="num">{len(eu_only)}</div>flagged by EU sources only</div>
  </div>
  <h2>By category</h2>
  <div class="cards">{by_category}</div>

  <h2>Top {TOP_N} by risk score</h2>
  <p>Hover over a score to see how it was calculated.</p>
  {table(vulns[:TOP_N])}

  <h2>Exploited per EU sources, missing from CISA's list</h2>
  <p class="note">These come from ENISA's European Vulnerability Database (EUVD). A US-only feed would miss them.
  "Added" here is when EU sources flagged them as exploited, which may be later than the first attacks.</p>
  {table(eu_only) if eu_only else "<p>None right now.</p>"}

  <h2>How the score works (0 to 100)</h2>
  <ul>
    <li><strong>EPSS, up to 35:</strong> FIRST's estimate of exploitation in the next 30 days.</li>
    <li><strong>Recency, up to 30:</strong> 30 if added in the last 30 days, 20 within 90 days, 10 within a year.</li>
    <li><strong>Category, up to 15:</strong> {weights}.</li>
    <li><strong>Ransomware, 10:</strong> CISA reports known use in ransomware campaigns.</li>
    <li><strong>EU-only, 10:</strong> exploited per EU sources but not on CISA's list.</li>
  </ul>
  <p>Sources: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV</a>,
  <a href="https://www.first.org/epss/">FIRST EPSS</a>,
  <a href="https://euvd.enisa.europa.eu/">ENISA EUVD</a>.</p>
</main>
<footer>Personal portfolio project built on public data. Not affiliated with or endorsed by any vendor. Not security advice.</footer>
</body>
</html>"""

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"Dashboard saved to {OUTPUT_FILE}")
    print(f"{len(vulns)} tracked, {len(recent)} in the last 30 days, {len(eu_only)} EU-only")


if __name__ == "__main__":
    main()