# MSP Stack Vulnerability Radar

**Live dashboard:** https://mikeegorovic.github.io/msp-vuln-radar/

A daily, automated radar of **actively exploited vulnerabilities in the tools managed service providers (MSPs) run**: remote management, firewalls, VPNs and backup. It combines US and EU threat data, scores each vulnerability for MSP risk, and republishes the dashboard every morning.

## Why this exists

MSPs run a small set of high-privilege tools that reach every customer at once. When one of those tools has an exploited flaw, a single compromise can become dozens of incidents. Most vulnerability feeds are US-centric and not filtered for the MSP stack, which makes them hard for a busy MSP to act on.

This radar answers one question each day: **which exploited vulnerabilities in my stack should I patch first?**

## What it found

On 8 December 2026, the radar tracked **246 exploited vulnerabilities in MSP products**. **4 of them were flagged as exploited by EU sources but were missing from CISA's US list**, including two in a backup console built specifically for MSPs. A US-only feed would have missed them. See the live dashboard for the current list.

## How it works

```
CISA KEV ──► filter for MSP vendors ──► add EPSS ──► add EU flag (ENISA EUVD) ──► score ──► dashboard
                                                    └─► find EU-only exploited vulns ─┘
```

| Script | What it does |
|---|---|
| `fetch_kev.py` | Downloads CISA's Known Exploited Vulnerabilities catalog (falls back to CISA's GitHub mirror) |
| `filter_kev.py` | Keeps only vendors on the MSP watchlist (`watchlist.json`) |
| `add_epss.py` | Adds FIRST's EPSS score: the probability of exploitation in the next 30 days |
| `add_euvd.py` | Adds ENISA's European Vulnerability Database ID and exploited flag |
| `find_eu_only.py` | Finds MSP vulnerabilities the EU lists as exploited but CISA doesn't |
| `score.py` | Combines everything into one transparent 0–100 risk score |
| `build_dashboard.py` | Publishes the results as a web page on GitHub Pages |

A GitHub Action (`.github/workflows/daily.yml`) runs the whole pipeline every morning at 06:17 UTC and commits the results.

## The risk score (0–100)

| Part | Points | Why |
|---|---|---|
| EPSS | up to 35 | Likelihood of exploitation in the next 30 days |
| Recency | up to 30 | Newly exploited flaws are the most urgent |
| MSP category | up to 15 | Remote management and backup weigh most: one compromise reaches every customer, and backups are ransomware's first target |
| Ransomware | 10 | CISA reports known use in ransomware campaigns |
| EU only | 10 | Exploited per EU sources, not yet on CISA's list |

Every score keeps its breakdown, so anyone can check the maths. The weightings live in `score.py` and are easy to tune.

## Why the EU view matters

- **NIS2** brings managed service providers into scope for cybersecurity risk management and incident reporting across the EU.
- The **Cyber Resilience Act** has required manufacturers to report actively exploited vulnerabilities in their products since 11 September 2026.
- **ENISA's EUVD** is the EU's own vulnerability database. Using it alongside CISA gives a broader view of exploitation than a US-only feed.

## Known limitations

- **Vendor-level matching:** the watchlist matches by vendor, so a vendor's non-MSP products can be included (Cisco uses product filters to avoid this).
- **EU dates:** the "exploited since" date from EU sources may reflect when an entry was added, not when attacks began.
- **EPSS saturation:** well-known flaws often score close to 100%, so EPSS alone can't rank them. That's why the score adds recency and category.
- **EU overlap:** ENISA's database includes CISA's list, so the EU flag adds the most value in the EU-only direction.

## Roadmap

- Weekly digest of new MSP-relevant exploited vulnerabilities
- Early-warning feed from vendor PSIRT advisories, covering vendors equally
- Watchlist refinements by product

## Run it yourself

Requires Python 3.10+. No API keys or extra packages are needed.

```bash
python fetch_kev.py
python filter_kev.py
python add_epss.py
python add_euvd.py
python find_eu_only.py
python score.py
python build_dashboard.py
```

## Ask Claude about the radar (MCP server)

`mcp_server.py` lets Claude or any other MCP client answer questions about the live radar data, such as "what are the top 3 backup risks, and why?" Its tools give a summary, the top risks by category, a search by vendor or product, the EU-only list and a score breakdown for any CVE.

It needs `pip install mcp`. The repository's `.mcp.json` registers it for Claude Code.

I wrote this for the current MCP Python library (version 2). Most online tutorials still use the older version 1 (FastMCP), which no longer works with version 2. If you follow guides elsewhere, that's why their code may fail.

## Data sources

- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST EPSS](https://www.first.org/epss/)
- [ENISA European Vulnerability Database (EUVD)](https://euvd.enisa.europa.eu/)

## About

A personal portfolio project by Mike Egorov, built on public data. Not affiliated with or endorsed by any vendor, and not security advice.