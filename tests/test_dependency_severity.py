"""Unit tests for OSV vulnerability severity resolution and CVSS vector parsing."""

import builtins
import sys
import types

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
    ],
)
def test_severity_parses_cvss_v3_vectors(vector: str, expected: str):
    score = _cvss_vector_to_score(vector)
    assert score is not None and score > 0
    vuln = {"severity": [{"type": "CVSS_V3", "score": vector}]}
    assert _severity(vuln) == expected


def test_cvss_v4_returns_none_without_cvss_package(monkeypatch):
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "cvss":
            raise ImportError("No module named 'cvss'")
        return real_import(name, *args, **kwargs)

    monkeypatch.delitem(sys.modules, "cvss", raising=False)
    monkeypatch.setattr(builtins, "__import__", fake_import)

    assert _cvss_vector_to_score(vector) is None
    assert _severity({"severity": [{"type": "CVSS_V4", "score": vector}]}) == "UNKNOWN"


def test_cvss_v4_uses_installed_cvss_package_when_available(monkeypatch):
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    fake_cvss = types.ModuleType("cvss")

    class FakeCVSS4:
        def __init__(self, raw: str):
            assert raw == vector
            self.base_score = 9.3

    fake_cvss.CVSS4 = FakeCVSS4
    monkeypatch.setitem(sys.modules, "cvss", fake_cvss)

    assert _cvss_vector_to_score(vector) == 9.3
    assert _severity({"severity": [{"type": "CVSS_V4", "score": vector}]}) == "CRITICAL"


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


def test_severity_defaults_to_unknown_when_missing_or_unparseable():
    assert _severity({}) == "UNKNOWN"
    assert _severity({"severity": [{"type": "CVSS_V3", "score": "invalid-vector"}]}) == "UNKNOWN"
    assert _severity({"database_specific": {}, "ecosystem_specific": {}}) == "UNKNOWN"
