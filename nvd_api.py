"""
nvd_api.py – NVD REST API v2 integration
Docs: https://nvd.nist.gov/developers/vulnerabilities
"""
import time
import logging
import requests
from packaging.version import Version, InvalidVersion

log = logging.getLogger(__name__)

NVD_BASE     = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SLEEP_NO_KEY = 6    # seconds between requests without API key
SLEEP_KEY    = 0.6  # seconds between requests with API key
MAX_RESULTS  = 2000


def _severity(cvss: float) -> str:
    if cvss >= 9.0: return "CRITICAL"
    if cvss >= 7.0: return "HIGH"
    if cvss >= 4.0: return "MEDIUM"
    if cvss > 0.0:  return "LOW"
    return "NONE"


def _extract_cvss(vuln: dict) -> tuple[float, str]:
    metrics = vuln.get("metrics", {})
    # Prefer CVSSv3.1 > CVSSv3.0 > CVSSv2
    for key in ("cvssMetricV31", "cvssMetricV30"):
        items = metrics.get(key, [])
        if items:
            score = items[0]["cvssData"]["baseScore"]
            return float(score), "CVSS:3.1"
    for key in ("cvssMetricV2",):
        items = metrics.get(key, [])
        if items:
            score = items[0]["cvssData"]["baseScore"]
            return float(score), "CVSS:2.0"
    return 0.0, "N/A"


def _remediation(component: str, ver: str, fix_ver: str) -> str:
    lines = []
    if fix_ver:
        try:
            v_cur  = Version(ver)
            v_fix  = Version(fix_ver)
            if v_fix > v_cur:
                lines.append(f"🔼 升版建議：將 {component} 從 {ver} 升級至 {fix_ver}")
        except InvalidVersion:
            lines.append(f"🔼 升版建議：升級至 {fix_ver}")

    lines += [
        f"🩹 Backport：若無法升版，可套用廠商 patch / OS 發行版安全修補包",
        f"🛡 緩解措施：",
        f"   • 限制元件 {component} 的網路存取，僅允許受信任的來源",
        f"   • 停用受影響功能（若不需要）",
        f"   • 防火牆規則隔離相關 port / 服務",
        f"   • 持續監控 NVD 發布更新，追蹤修補進度",
    ]
    return "\n".join(lines)


def query_cves_for_component(name: str, version: str, api_key: str = "") -> list[dict]:
    """Query NVD CPE/keyword search for a single component."""
    headers = {}
    if api_key:
        headers["apiKey"] = api_key

    sleep_time = SLEEP_KEY if api_key else SLEEP_NO_KEY
    results    = []

    # Try keyword search (works without CPE dictionary)
    params = {
        "keywordSearch": f"{name} {version}",
        "resultsPerPage": 20,
        "startIndex": 0,
    }

    try:
        time.sleep(sleep_time)
        resp = requests.get(NVD_BASE, params=params, headers=headers, timeout=30)
        if resp.status_code == 403:
            log.warning("NVD API key invalid or rate limited")
            return []
        resp.raise_for_status()
        data = resp.json()
    except Exception as e:
        log.error(f"NVD query error for {name}@{version}: {e}")
        return []

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        desc   = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        cvss, cvss_ver = _extract_cvss(cve)

        # Try to extract fix version from CPE match ranges
        fix_ver = ""
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                for cpe in node.get("cpeMatch", []):
                    if cpe.get("vulnerable"):
                        fix_ver = (cpe.get("versionEndExcluding") or
                                   cpe.get("versionEndIncluding") or "")
                        if fix_ver:
                            break

        nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        pub_date = cve.get("published", "")[:10]
        mod_date = cve.get("lastModified", "")[:10]

        results.append({
            "cve_id":         cve_id,
            "component":      name,
            "component_ver":  version,
            "cvss_score":     cvss,
            "cvss_version":   cvss_ver,
            "severity":       _severity(cvss),
            "description":    desc[:1000],
            "published_date": pub_date,
            "modified_date":  mod_date,
            "nvd_url":        nvd_url,
            "fix_version":    fix_ver,
            "remediation":    _remediation(name, version, fix_ver),
        })

    return results


def batch_query(components: list[dict], api_key: str = "",
                progress_cb=None) -> list[dict]:
    """Query NVD for all components. progress_cb(done, total) optional."""
    all_results = []
    total = len(components)
    for i, comp in enumerate(components):
        if progress_cb:
            progress_cb(i, total)
        name = comp.get("name", "")
        ver  = comp.get("version", "")
        if not name:
            continue
        cves = query_cves_for_component(name, ver, api_key)
        all_results.extend(cves)
        log.info(f"[{i+1}/{total}] {name}@{ver} → {len(cves)} CVE(s)")
    if progress_cb:
        progress_cb(total, total)
    return all_results
