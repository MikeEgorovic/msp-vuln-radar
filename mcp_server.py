"""MCP server: lets Claude (or any MCP client) ask questions about the radar's data."""
import json
import os
import time
import urllib.request

from mcp.server import MCPServer

# Read the latest data from GitHub, so answers match the live dashboard.
# If GitHub can't be reached, fall back to the copy on this computer.
DATA_URL = "https://raw.githubusercontent.com/MikeEgorovic/msp-vuln-radar/main/data/scored.json"
LOCAL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "scored.json")
CACHE_SECONDS = 3600

server = MCPServer(
    "msp-vuln-radar",
    instructions=(
        "Exploited vulnerabilities in MSP tools (remote management, firewalls, VPNs, backup), "
        "from CISA KEV, FIRST EPSS and ENISA EUVD, with a 0-100 risk score. Updated daily."
    ),
)
_cache = {"time": 0, "data": None}


def load():
    """Return the scored vulnerabilities, downloading at most once an hour."""
    if _cache["data"] is not None and time.time() - _cache["time"] < CACHE_SECONDS:
        return _cache["data"]
    try:
        request = urllib.request.Request(DATA_URL, headers={"User-Agent": "msp-vuln-radar-mcp"})
        with urllib.request.urlopen(request, timeout=30) as response:
            data = json.load(response)
    except Exception:
        with open(LOCAL_FILE, encoding="utf-8") as f:
            data = json.load(f)
    _cache.update(time=time.time(), data=data)
    return data


def brief(v):
    """The fields worth showing in a list."""
    return {
        "score": v["score"],
        "cve": v["cveID"],
        "euvd": v.get("euvd_id"),
        "vendor": v["vendor"],
        "product": v["product"],
        "category": v["category"],
        "added": v["added"],
        "source": v["source"],
    }


@server.tool()
def radar_summary() -> dict:
    """Overall numbers: total tracked, count per category, EU-only count, and the top 5."""
    data = load()
    categories = {}
    for v in data:
        categories[v["category"]] = categories.get(v["category"], 0) + 1
    return {
        "total": len(data),
        "by_category": categories,
        "eu_only": sum(v["source"] == "EU only" for v in data),
        "top_5": [brief(v) for v in data[:5]],
    }


@server.tool()
def top_risks(limit: int = 10, category: str = "") -> list[dict]:
    """Highest-scoring vulnerabilities. Optional category: Remote management, Firewalls, VPNs or Backup."""
    data = load()
    if category:
        data = [v for v in data if v["category"].lower() == category.lower()]
    return [brief(v) for v in data[: max(1, min(limit, 50))]]


@server.tool()
def search_vulnerabilities(vendor: str = "", product: str = "") -> list[dict]:
    """Find vulnerabilities by vendor and/or product name (partial, case-insensitive), highest score first."""
    data = load()
    results = [
        v for v in data
        if vendor.lower() in v["vendor"].lower() and product.lower() in v["product"].lower()
    ]
    return [brief(v) for v in results[:50]]


@server.tool()
def eu_only() -> list[dict]:
    """Vulnerabilities EU sources (ENISA EUVD) list as exploited but CISA's KEV does not."""
    return [brief(v) for v in load() if v["source"] == "EU only"]


@server.tool()
def explain_score(vulnerability_id: str) -> dict:
    """Full details and score breakdown for one CVE or EUVD ID."""
    wanted = vulnerability_id.strip().upper()
    for v in load():
        if wanted in ((v["cveID"] or "").upper(), (v.get("euvd_id") or "").upper()):
            return {**brief(v), "score_parts": v["score_parts"], "epss": v["epss"],
                    "ransomware": v["ransomware"], "description": v.get("description")}
    return {"error": f"{vulnerability_id} is not in the radar"}


if __name__ == "__main__":
    server.run()  # talks to the client over stdio