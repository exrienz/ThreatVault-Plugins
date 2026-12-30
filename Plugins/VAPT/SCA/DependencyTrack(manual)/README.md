# Dependency-Track (Manual) — ThreatVault Plugin

Processes a Dependency-Track **manual** export (CycloneDX JSON, `*-withVulnerabilities.cdx.json`, CycloneDX 1.5) into ThreatVault VAPT format.

This is not the same ingest as [DependencyTrack(auto)](../DependencyTrack(auto)/): the auto plugin reads a pre-transformed CSV (`text/csv`), while this plugin reads the raw CycloneDX BOM (`application/json` / `json`). The mapping conventions (port `0`, `<br/>` newlines, `no evidence provided`) are borrowed from the auto plugin.

## Usage

In Dependency-Track, open the project and export the BOM with vulnerabilities (CycloneDX), then upload the resulting `.cdx.json` file through ThreatVault with this plugin.

```python
from dependencytrack import process

df = process(Path("x-withVulnerabilities.cdx.json").read_bytes(), "application/json")
```

## Field mapping

One row per vulnerability × affected component (`vulnerabilities[].affects[].ref` → `components[].bom-ref`).

| ThreatVault field | Source |
|---|---|
| `cve` | `vulnerabilities[].id` verbatim — `CVE-*`, `GHSA-*` and `PYSEC-*` all accepted |
| `risk` | Highest `ratings[].severity`, uppercased. `unknown` / `unassigned` / missing severity → row skipped |
| `host` | `metadata.component.name` (project); defaults to `Refer to assigned label` |
| `port` | `0` (Int64) |
| `name` | `group:name@version : <advisory-id>` for the affected component |
| `description` | `vulnerabilities[].description` (`\n` → `<br/>`) |
| `remediation` | `recommendation` if present, else `Upgrade <component> to a version that resolves <advisory-id>` |
| `evidence` | Component PURL, source, CWE, published/updated; else `no evidence provided` |
| `vpr_score` | `ratings[].score` if present, else `""` |

## Test

```bash
pip install polars
python test_dependencytrack.py
```

The test uses a synthetic CycloneDX payload — no sample scan data is kept in the repo. Findings with `unknown` severity (e.g. a `PYSEC-*` advisory with no rating) are skipped.
