#!/usr/bin/env python3
"""Test script for the Dependency-Track (manual) CycloneDX plugin."""

import json
import sys

import polars as pl

from dependencytrack import process

EXPECTED_COLUMNS = ["cve", "risk", "host", "port", "name", "description", "remediation", "evidence", "vpr_score"]
VALID_RISKS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def check_common(df: pl.DataFrame, label: str) -> None:
    assert df.columns == EXPECTED_COLUMNS, f"{label}: column mismatch: {df.columns}"
    assert df["port"].dtype == pl.Int64, f"{label}: port must be Int64, got {df['port'].dtype}"
    for col in EXPECTED_COLUMNS:
        if col == "port":
            continue
        assert df[col].dtype == pl.Utf8, f"{label}: {col} must be Utf8, got {df[col].dtype}"
        assert df[col].null_count() == 0, f"{label}: {col} has nulls"
    assert set(df["risk"].unique().to_list()) <= set(VALID_RISKS), f"{label}: invalid risk values"
    print(f"  OK {label}: {len(df)} rows, schema and risk values valid")


def test_edge_cases() -> None:
    print("Edge cases ...")

    empty = process(b'{"bomFormat": "CycloneDX", "vulnerabilities": []}', "json")
    check_common(empty, "empty vulnerabilities")
    assert len(empty) == 0

    skipped = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"name": "demo/app"}},
        "components": [{"bom-ref": "c1", "name": "lib", "version": "1.0", "purl": "pkg:npm/lib@1.0"}],
        "vulnerabilities": [
            {"id": "GHSA-0000-0000-0001", "ratings": [{"severity": "unknown"}], "affects": [{"ref": "c1"}]},
            {"id": "GHSA-0000-0000-0002", "ratings": [{"severity": "unassigned"}], "affects": [{"ref": "c1"}]},
            {"id": "GHSA-0000-0000-0003", "affects": [{"ref": "c1"}]},
            {"id": "CVE-2024-0001", "ratings": [{"severity": "high"}], "description": "line1\nline2",
             "affects": [{"ref": "c1"}, {"ref": "missing-ref"}]},
        ],
    }
    df = process(json.dumps(skipped).encode(), "json")
    check_common(df, "skip unknown/unassigned/missing + multi-affects")
    assert df["cve"].to_list() == ["CVE-2024-0001", "CVE-2024-0001"], df["cve"].to_list()
    assert "<br/>" in df["description"][0]
    assert "Unresolved component ref: missing-ref" in df["evidence"][1]

    no_host = {
        "bomFormat": "CycloneDX",
        "components": [],
        "vulnerabilities": [
            {"id": "PYSEC-2026-999", "ratings": [{"severity": "low"}], "affects": [{"ref": "x"}]},
        ],
    }
    df = process(json.dumps(no_host).encode(), "json")
    assert df["host"][0] == "Refer to assigned label", df["host"][0]
    assert df["cve"][0] == "PYSEC-2026-999"
    print("  OK host default is 'Refer to assigned label'")

    try:
        process(b"{}", "text/csv")
    except ValueError:
        print("  OK text/csv rejected with ValueError")
    else:
        raise AssertionError("text/csv should raise ValueError")


def sample_payload() -> bytes:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"type": "application", "name": "its/threatvault", "version": "main"}},
        "components": [
            {"bom-ref": "c1", "name": "starlette", "version": "0.46.2", "purl": "pkg:pypi/starlette@0.46.2"},
            {"bom-ref": "c2", "group": "ch.qos.logback", "name": "logback-core", "version": "1.5.20",
             "purl": "pkg:maven/ch.qos.logback/logback-core@1.5.20"},
        ],
        "vulnerabilities": [
            {"id": "GHSA-qqpg-mvqg-649v", "source": {"name": "GITHUB"},
             "ratings": [{"severity": "low"}], "cwes": [20],
             "description": "Example\nadvisory", "affects": [{"ref": "c2"}]},
            {"id": "PYSEC-2026-249", "source": {"name": "OSV"},
             "ratings": [{"severity": "high"}], "affects": [{"ref": "c1"}]},
            {"id": "PYSEC-2026-161", "source": {"name": "OSV"},
             "ratings": [{"severity": "unknown"}], "affects": [{"ref": "c1"}]},
        ],
    }
    return json.dumps(payload).encode()


def main() -> None:
    df = process(sample_payload(), "application/json")
    check_common(df, "synthetic CycloneDX sample")
    assert len(df) == 2, f"expected 2 rows (unknown severity skipped), got {len(df)}"
    assert "PYSEC-2026-161" not in df["cve"].to_list(), "unknown-severity finding must be skipped"
    assert "PYSEC-2026-249" in df["cve"].to_list(), "PYSEC ids must be accepted in cve"
    assert "GHSA-qqpg-mvqg-649v" in df["cve"].to_list(), "GHSA ids must be accepted in cve"
    assert df["host"].unique().to_list() == ["its/threatvault"]
    print(df.select(["cve", "risk", "host", "name"]))

    test_edge_cases()
    print("\nAll tests passed!")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback

        traceback.print_exc()
        sys.exit(1)
