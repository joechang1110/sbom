"""
scanner.py – Orchestrate SBOM scanning using selected tool.
Supports: nvd-api, cve-bin-tool, syft+nvd, grype
"""
import subprocess
import json
import os
import logging
import tempfile
import threading

from sbom_parser import parse as sbom_parse
import nvd_api
from database import (
    get_setting, update_task_status, insert_cve_results, get_task
)

log = logging.getLogger(__name__)

# Severity rank for display
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, "UNKNOWN": 0}


def _severity(score: float) -> str:
    if score >= 9.0: return "CRITICAL"
    if score >= 7.0: return "HIGH"
    if score >= 4.0: return "MEDIUM"
    if score > 0.0:  return "LOW"
    return "NONE"


# ── cve-bin-tool ──────────────────────────────────────────────────────────────

def _run_cve_bin_tool(sbom_file: str, api_key: str) -> list[dict]:
    """Run cve-bin-tool with SBOM input, parse JSON output."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        out_path = tf.name
    try:
        cmd = ["cve-bin-tool", "--sbom", sbom_file, "--format", "json", "-o", out_path]
        if api_key:
            cmd += ["--nvd-api-key", api_key]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        log.info(f"cve-bin-tool stdout: {result.stdout[:500]}")
        if result.returncode not in (0, 1):  # 1 = vulnerabilities found
            log.error(f"cve-bin-tool stderr: {result.stderr[:500]}")
        if not os.path.exists(out_path):
            return []
        with open(out_path) as f:
            data = json.load(f)
        results = []
        for item in data:
            cve_id = item.get("cve_number", "")
            comp   = item.get("product", "")
            ver    = item.get("version", "")
            score  = float(item.get("cvss3_score") or item.get("cvss_score") or 0)
            sev    = item.get("severity", _severity(score)).upper()
            nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            results.append({
                "cve_id": cve_id, "component": comp, "component_ver": ver,
                "cvss_score": score, "cvss_version": "CVSS:3.1",
                "severity": sev, "description": item.get("remarks",""),
                "published_date": "", "modified_date": "",
                "nvd_url": nvd_url, "fix_version": "",
                "remediation": _build_remediation(comp, ver, ""),
            })
        return results
    except FileNotFoundError:
        log.warning("cve-bin-tool not installed")
        return []
    except Exception as e:
        log.error(f"cve-bin-tool error: {e}")
        return []
    finally:
        if os.path.exists(out_path):
            os.unlink(out_path)


# ── grype ─────────────────────────────────────────────────────────────────────

def _run_grype(sbom_file: str) -> list[dict]:
    """Run grype against SBOM file, parse JSON output."""
    try:
        cmd = ["grype", f"sbom:{sbom_file}", "-o", "json"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        data = json.loads(result.stdout)
        results = []
        for match in data.get("matches", []):
            vuln = match.get("vulnerability", {})
            art  = match.get("artifact", {})
            cve_id = vuln.get("id", "")
            comp   = art.get("name", "")
            ver    = art.get("version", "")
            score  = 0.0
            cvss_list = vuln.get("cvss", [])
            for cv in cvss_list:
                s = cv.get("metrics", {}).get("baseScore", 0)
                if s > score:
                    score = float(s)
            sev = vuln.get("severity", "UNKNOWN").upper()
            desc = vuln.get("description", "")[:1000]
            fix_ver = ""
            for fix in match.get("vulnerability", {}).get("fix", {}).get("versions", []):
                fix_ver = fix; break
            nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            results.append({
                "cve_id": cve_id, "component": comp, "component_ver": ver,
                "cvss_score": score, "cvss_version": "CVSS:3.1",
                "severity": sev, "description": desc,
                "published_date": "", "modified_date": "",
                "nvd_url": nvd_url, "fix_version": fix_ver,
                "remediation": _build_remediation(comp, ver, fix_ver),
            })
        return results
    except FileNotFoundError:
        log.warning("grype not installed")
        return []
    except Exception as e:
        log.error(f"grype error: {e}")
        return []


# ── syft → NVD API ────────────────────────────────────────────────────────────

def _run_syft_then_nvd(sbom_file: str, api_key: str) -> list[dict]:
    """Run syft to generate CycloneDX SBOM, then query NVD."""
    with tempfile.NamedTemporaryFile(suffix=".cdx.json", delete=False) as tf:
        cdx_path = tf.name
    try:
        cmd = ["syft", sbom_file, "-o", f"cyclonedx-json={cdx_path}"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0 or not os.path.exists(cdx_path):
            log.warning("syft failed or no output")
            return []
        _, components = sbom_parse(cdx_path)
        return nvd_api.batch_query(components, api_key)
    except FileNotFoundError:
        log.warning("syft not installed")
        return []
    except Exception as e:
        log.error(f"syft error: {e}")
        return []
    finally:
        if os.path.exists(cdx_path):
            os.unlink(cdx_path)


def _build_remediation(component: str, ver: str, fix_ver: str) -> str:
    lines = []
    if fix_ver:
        lines.append(f"🔼 升版建議：將 {component} 從 {ver} 升級至 {fix_ver}")
    lines += [
        "🩹 Backport：套用廠商提供的安全修補包（OS security update）",
        f"🛡 緩解措施：",
        f"   • 防火牆規則限制 {component} 相關服務的網路存取",
        f"   • 停用受影響功能（若非必要）",
        f"   • 啟用入侵偵測 / WAF 保護",
        f"   • 持續追蹤 NVD / 廠商安全公告",
    ]
    return "\n".join(lines)


# ── Main scan entry point ──────────────────────────────────────────────────────

def run_scan(task_id: int):
    """Called in a background thread. Updates DB with results."""
    task = get_task(task_id)
    if not task:
        log.error(f"Task {task_id} not found")
        return

    update_task_status(task_id, "running")
    try:
        sbom_file = task["sbom_file"]
        tool      = task["tool"] or "nvd-api"
        api_key   = get_setting("nvd_api_key", "")

        if not sbom_file or not os.path.exists(sbom_file):
            log.error(f"SBOM file missing: {sbom_file}")
            update_task_status(task_id, "error")
            return

        results = []

        if tool == "cve-bin-tool":
            results = _run_cve_bin_tool(sbom_file, api_key)

        elif tool == "grype":
            results = _run_grype(sbom_file)

        elif tool == "syft":
            results = _run_syft_then_nvd(sbom_file, api_key)

        else:  # nvd-api (default)
            _, components = sbom_parse(sbom_file)
            if not components:
                log.warning(f"No components parsed from {sbom_file}")
            results = nvd_api.batch_query(components, api_key)

        # Deduplicate by (cve_id, component)
        seen = set()
        deduped = []
        for r in results:
            key = (r["cve_id"], r["component"].lower())
            if key not in seen and r["cve_id"]:
                seen.add(key)
                deduped.append(r)

        insert_cve_results(task_id, deduped)
        update_task_status(task_id, "done")
        log.info(f"Scan task {task_id} done: {len(deduped)} CVE(s)")

    except Exception as e:
        log.exception(f"Scan task {task_id} failed: {e}")
        update_task_status(task_id, "error")


def start_scan_thread(task_id: int):
    t = threading.Thread(target=run_scan, args=(task_id,), daemon=True)
    t.start()
    return t
