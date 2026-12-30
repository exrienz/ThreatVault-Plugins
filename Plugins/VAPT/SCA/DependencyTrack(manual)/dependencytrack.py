"""
Dependency-Track (Manual) Plugin for ThreatVault

Processes Dependency-Track manual exports in CycloneDX JSON format
(files named ``*-withVulnerabilities.cdx.json``, CycloneDX 1.5) into
ThreatVault VAPT format.

Unlike Plugins/VAPT/SCA/DependencyTrack(auto), which ingests a
pre-transformed CSV (``text/csv``), this plugin ingests the raw
CycloneDX BOM (``application/json``): ``metadata.component`` is the
scanned project, ``components[]`` are the libraries (keyed by
``bom-ref``), and ``vulnerabilities[]`` link back to components via
``affects[].ref``.

Mapping follows the DependencyTrack(auto) conventions where the
source allows it: port is always 0, text fields replace newlines
with ``<br/>``, blank evidence becomes "no evidence provided", and
there is no VPR score. Differences forced by the manual source:
``cve`` carries the advisory id verbatim (CVE-*, GHSA-* and PYSEC-*
are all accepted), and vulnerabilities whose severity is unknown,
unassigned or missing are skipped instead of being processed.
"""

import json

import polars as pl

_SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
_HOST_DEFAULT = "Refer to assigned label"

_SCHEMA = {
    "cve": pl.Utf8,
    "risk": pl.Utf8,
    "host": pl.Utf8,
    "port": pl.Int64,
    "name": pl.Utf8,
    "description": pl.Utf8,
    "remediation": pl.Utf8,
    "evidence": pl.Utf8,
    "vpr_score": pl.Utf8,
}


def process(file: bytes, file_type: str) -> pl.DataFrame:
    """
    Process a Dependency-Track CycloneDX JSON export to ThreatVault VAPT format.

    Args:
        file: Raw file content as bytes.
        file_type: Type string. The ThreatVault backend passes the filename
            extension, lowercased ("json"); repo-side tests may pass the
            MIME type ("application/json"). Both are accepted.

    Returns:
        Polars DataFrame with columns, in exact order:
        cve, risk, host, port, name, description, remediation, evidence,
        vpr_score. One row per vulnerability x affected component.
        Vulnerabilities with unknown/unassigned/missing severity are skipped.

    Raises:
        ValueError: If file_type is not JSON, the payload is not valid JSON,
            or the payload is not a CycloneDX BOM object.
    """
    if file_type.lower() not in ("json", "application/json"):
        raise ValueError(f"File type not supported: {file_type}. Expected 'json' or 'application/json'")

    try:
        data = json.loads(file.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON content: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Unsupported Dependency-Track format. Expected a CycloneDX JSON object.")

    if data.get("bomFormat") not in (None, "CycloneDX"):
        raise ValueError(f"Unsupported BOM format: {data.get('bomFormat')}. Expected 'CycloneDX'.")

    host = _project_host(data)
    components = {
        c["bom-ref"]: c
        for c in data.get("components") or []
        if isinstance(c, dict) and c.get("bom-ref")
    }

    records = []
    for vuln in data.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        record_base = _vulnerability_base(vuln)
        if record_base is None:
            continue  # unknown / unassigned / missing severity: skip

        affects = vuln.get("affects") or []
        refs = [a.get("ref") for a in affects if isinstance(a, dict)] or [None]
        for ref in refs:
            records.append(_build_record(record_base, vuln, components.get(ref), ref, host))

    if not records:
        return pl.DataFrame(schema=_SCHEMA)

    df = pl.DataFrame(records, schema=_SCHEMA)
    return df.select(list(_SCHEMA.keys()))


def _project_host(data: dict) -> str:
    component = (data.get("metadata") or {}).get("component") or {}
    name = component.get("name") if isinstance(component, dict) else None
    if name and str(name).strip():
        return str(name)
    return _HOST_DEFAULT


def _best_rating(vuln: dict) -> dict | None:
    """Return the highest-severity valid rating, or None if none is usable."""
    best = None
    for rating in vuln.get("ratings") or []:
        if not isinstance(rating, dict):
            continue
        severity = str(rating.get("severity") or "").upper()
        if severity not in _SEVERITY_ORDER:
            continue
        if best is None or _SEVERITY_ORDER[severity] > _SEVERITY_ORDER[best["_severity"]]:
            best = {**rating, "_severity": severity}
    return best


def _vulnerability_base(vuln: dict) -> dict | None:
    rating = _best_rating(vuln)
    if rating is None:
        return None

    advisory_id = str(vuln.get("id") or "")
    description = str(vuln.get("description") or "").strip() or "No description available"
    score = rating.get("score")
    return {
        "cve": advisory_id,
        "risk": rating["_severity"],
        "description": description.replace("\n", "<br/>"),
        "vpr_score": "" if score is None else str(score),
        "_advisory_id": advisory_id,
        "_recommendation": str(vuln.get("recommendation") or ""),
    }


def _component_display(component: dict | None) -> str:
    if not component:
        return ""
    name = str(component.get("name") or "")
    group = str(component.get("group") or "")
    version = str(component.get("version") or "")
    label = f"{group}:{name}" if group and name else name or group
    if label and version:
        return f"{label}@{version}"
    return label


def _build_record(base: dict, vuln: dict, component: dict | None, ref, host: str) -> dict:
    advisory_id = base["_advisory_id"]
    display = _component_display(component)

    if display:
        name = f"{display} : {advisory_id}" if advisory_id else display
    else:
        name = advisory_id

    if base["_recommendation"]:
        remediation = base["_recommendation"]
    elif display:
        remediation = f"Upgrade {display} to a version that resolves {advisory_id}"
    else:
        remediation = f"Upgrade the affected component to a version that resolves {advisory_id}"
    remediation = remediation.replace("\n", "<br/>")

    return {
        "cve": base["cve"],
        "risk": base["risk"],
        "host": host,
        "port": 0,
        "name": name,
        "description": base["description"],
        "remediation": remediation,
        "evidence": _build_evidence(vuln, component, ref),
        "vpr_score": base["vpr_score"],
    }


def _build_evidence(vuln: dict, component: dict | None, ref) -> str:
    lines = []
    if component and component.get("purl"):
        lines.append(f"Component PURL: {component['purl']}")
    if ref and component is None:
        lines.append(f"Unresolved component ref: {ref}")
    source = (vuln.get("source") or {}).get("name")
    if source:
        lines.append(f"Source: {source}")
    cwes = vuln.get("cwes") or []
    if cwes:
        lines.append("CWE: " + ", ".join(f"CWE-{c}" for c in cwes))
    if vuln.get("published"):
        lines.append(f"Published: {vuln['published']}")
    if vuln.get("updated"):
        lines.append(f"Updated: {vuln['updated']}")
    if not lines:
        return "no evidence provided"
    return "<br/>".join(lines)
