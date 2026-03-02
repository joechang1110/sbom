"""
sbom_parser.py – Parse CycloneDX (JSON/XML) and SPDX (JSON/RDF/tag-value) SBOM files.
Returns list of dicts: {name, version, purl, type}
"""
import json
import os
import re
try:
    from lxml import etree as ET
except ImportError:
    import xml.etree.ElementTree as ET

CDXNS = "http://cyclonedx.org/schema/bom"


def detect_format(filepath: str) -> str:
    ext = os.path.splitext(filepath)[1].lower()
    if ext in (".json",):
        try:
            with open(filepath, encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            if "bomFormat" in data:
                return "cyclonedx-json"
            if "SPDXID" in data or "spdxVersion" in data:
                return "spdx-json"
        except Exception:
            pass
    if ext in (".xml",):
        try:
            tree = ET.parse(filepath)
            root = tree.getroot()
            tag = root.tag.lower()
            if "cyclonedx" in tag or "bom" in tag:
                return "cyclonedx-xml"
        except Exception:
            pass
    if ext in (".spdx",):
        return "spdx-tv"
    if ext in (".rdf", ".rdf.xml"):
        return "spdx-rdf"
    # Guess from content
    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            head = f.read(512)
        if "bomFormat" in head or "cyclonedx" in head.lower():
            return "cyclonedx-json" if ext == ".json" else "cyclonedx-xml"
        if "spdxVersion" in head or "SPDXVersion" in head:
            return "spdx-tv"
    except Exception:
        pass
    return "unknown"


def parse(filepath: str) -> tuple[str, list[dict]]:
    """Returns (format_name, components)"""
    fmt = detect_format(filepath)
    parsers = {
        "cyclonedx-json": _parse_cdx_json,
        "cyclonedx-xml":  _parse_cdx_xml,
        "spdx-json":      _parse_spdx_json,
        "spdx-tv":        _parse_spdx_tv,
    }
    fn = parsers.get(fmt, _parse_generic)
    try:
        components = fn(filepath)
    except Exception as e:
        components = _parse_generic(filepath)
        fmt = "generic"
    return fmt, _dedupe(components)


# ── CycloneDX JSON ────────────────────────────────────────────────────────────

def _parse_cdx_json(filepath: str) -> list[dict]:
    with open(filepath, encoding="utf-8", errors="replace") as f:
        data = json.load(f)
    comps = []
    for c in data.get("components", []):
        name    = c.get("name", "")
        version = c.get("version", "")
        purl    = c.get("purl", "")
        ctype   = c.get("type", "library")
        if name:
            comps.append({"name": name, "version": version,
                          "purl": purl, "type": ctype})
    return comps


# ── CycloneDX XML ─────────────────────────────────────────────────────────────

def _parse_cdx_xml(filepath: str) -> list[dict]:
    tree = ET.parse(filepath)
    root = tree.getroot()
    ns = _detect_ns(root.tag)
    comps = []

    def _find_all(parent, tag):
        return parent.findall(f"{ns}{tag}") if ns else parent.findall(tag)

    for comp_el in _find_all(root, "components"):
        for c in _find_all(comp_el, "component"):
            name = _text(_find_first(c, "name", ns))
            ver  = _text(_find_first(c, "version", ns))
            purl = _text(_find_first(c, "purl", ns))
            ct   = c.get("type", "library")
            if name:
                comps.append({"name": name, "version": ver or "",
                              "purl": purl or "", "type": ct})
    return comps


def _detect_ns(tag: str) -> str:
    m = re.match(r"\{([^}]+)\}", tag)
    return f"{{{m.group(1)}}}" if m else ""


def _find_first(el, tag, ns=""):
    found = el.find(f"{ns}{tag}") if ns else el.find(tag)
    return found


def _text(el) -> str:
    return el.text.strip() if el is not None and el.text else ""


# ── SPDX JSON ─────────────────────────────────────────────────────────────────

def _parse_spdx_json(filepath: str) -> list[dict]:
    with open(filepath, encoding="utf-8", errors="replace") as f:
        data = json.load(f)
    comps = []
    for pkg in data.get("packages", []):
        name    = pkg.get("name", "")
        version = pkg.get("versionInfo", "")
        purl    = ""
        for ref in pkg.get("externalRefs", []):
            if ref.get("referenceType") == "purl":
                purl = ref.get("referenceLocator", "")
                break
        if name:
            comps.append({"name": name, "version": version,
                          "purl": purl, "type": "library"})
    return comps


# ── SPDX Tag-Value ────────────────────────────────────────────────────────────

def _parse_spdx_tv(filepath: str) -> list[dict]:
    comps = []
    current: dict = {}
    with open(filepath, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line.startswith("PackageName:"):
                if current.get("name"):
                    comps.append(current)
                current = {"name": line.split(":", 1)[1].strip(),
                           "version": "", "purl": "", "type": "library"}
            elif line.startswith("PackageVersion:") and current:
                current["version"] = line.split(":", 1)[1].strip()
            elif line.startswith("ExternalRef:") and "purl" in line.lower() and current:
                parts = line.split()
                if len(parts) >= 3:
                    current["purl"] = parts[-1]
    if current.get("name"):
        comps.append(current)
    return comps


# ── Generic fallback ──────────────────────────────────────────────────────────

def _parse_generic(filepath: str) -> list[dict]:
    """Try to extract name/version pairs from any text/JSON file."""
    comps = []
    try:
        with open(filepath, encoding="utf-8", errors="replace") as f:
            content = f.read()
        # JSON array of objects with name/version
        try:
            data = json.loads(content)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict) and item.get("name"):
                        comps.append({"name": item.get("name",""),
                                      "version": item.get("version",""),
                                      "purl": item.get("purl",""),
                                      "type": item.get("type","library")})
            elif isinstance(data, dict):
                for key in ("components","packages","artifacts","dependencies"):
                    if isinstance(data.get(key), list):
                        for item in data[key]:
                            if isinstance(item, dict) and item.get("name"):
                                comps.append({"name": item.get("name",""),
                                              "version": item.get("version",""),
                                              "purl": "", "type": "library"})
        except json.JSONDecodeError:
            # Try regex extraction
            pattern = re.compile(
                r'"?(?:name|package|component)"?\s*[=:]\s*"?([A-Za-z0-9._\-]+)"?\s*[,\n]'
                r'.*?"?version"?\s*[=:]\s*"?([0-9A-Za-z._\-]+)"?',
                re.DOTALL | re.IGNORECASE
            )
            for m in pattern.finditer(content[:50000]):
                comps.append({"name": m.group(1), "version": m.group(2),
                              "purl": "", "type": "library"})
    except Exception:
        pass
    return comps


def _dedupe(comps: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for c in comps:
        key = (c["name"].lower(), c.get("version","").lower())
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out
