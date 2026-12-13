"""Unit tests for OSV vulnerability severity resolution and CVSS vector parsing."""

import pytest

from secguard.dependency_scanner import _cvss_vector_to_score, _severity


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        # CVSS 3.1 Critical (9.8)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRITICAL"),
        # CVSS 3.0 Critical (9.8)
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CRITICAL"),
        # CVSS 3.1 High (7.5)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "HIGH"),
        # CVSS 3.1 Medium (6.1, Scope Changed)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "MEDIUM"),
        # CVSS 3.1 Low (3.1)
        ("CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N", "LOW"),
        # CVSS 4.0 Critical
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CRITICAL"),
        # CVSS 4.0 High
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "HIGH"),
        # CVSS 4.0 Medium
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", "MEDIUM"),
        # CVSS 4.0 Low
        ("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", "LOW"),
    ],
)
def test_severity_parses_cvss_vectors(vector: str, expected: str):
    score = _cvss_vector_to_score(vector)
    assert score is not None and score > 0
    vuln = {"severity": [{"type": "CVSS_V3", "score": vector}]}
    assert _severity(vuln) == expected


def test_severity_checks_ecosystem_specific_top_level_and_affected():
    assert _severity({"ecosystem_specific": {"severity": "HIGH"}}) == "HIGH"
    assert _severity({"ecosystem_specific": {"severity": "MODERATE"}}) == "MEDIUM"
    assert _severity({
        "affected": [
            {"ecosystem_specific": {"severity": "CRITICAL"}},
        ],
    }) == "CRITICAL"


def test_severity_prefers_highest_candidate_across_sources():
    vuln = {
        "ecosystem_specific": {"severity": "LOW"},
        "database_specific": {"severity": "MODERATE"},
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        ],
    }
    assert _severity(vuln) == "CRITICAL"


def test_severity_defaults_to_low_when_missing_or_unparseable():
    assert _severity({}) == "LOW"
    assert _severity({"severity": [{"type": "CVSS_V3", "score": "invalid-vector"}]}) == "LOW"
    assert _severity({"database_specific": {}, "ecosystem_specific": {}}) == "LOW"
