"""Unit tests for OSV vulnerability severity resolution."""

from secguard.dependency_scanner import _severity


def test_severity_reads_database_specific_and_severity_entries():
    assert _severity({"id": "GHSA-test-1", "database_specific": {"severity": "HIGH"}}) == "HIGH"
    assert _severity({"id": "GHSA-test-2", "database_specific": {"severity": "MODERATE"}}) == "MEDIUM"
    assert _severity({"id": "PYSEC-test-1", "severity": [{"type": "CVSS_V3", "score": "9.1"}]}) == "CRITICAL"
    assert _severity({"id": "PYSEC-test-2", "severities": [{"level": "low"}]}) == "LOW"


def test_severity_returns_unknown_when_missing():
    assert _severity({"id": "PYSEC-2024-38"}) == "UNKNOWN"
    assert _severity({"id": "GHSA-qw6h-vgh9-j6wx", "severity": None}) == "UNKNOWN"
    assert _severity({"id": "GHSA-test-3", "ecosystem_specific": {"severity": "HIGH"}}) == "UNKNOWN"
