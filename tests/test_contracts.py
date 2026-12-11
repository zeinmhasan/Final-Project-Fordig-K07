import json
from pathlib import Path

import pytest

from modules.common.contracts import validate_file, validate_iocs, validate_static

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("name", ["static.json", "hooks.log", "dns.log", "flows.har", "iocs.json", "rules.yar"])
def test_fixtures_follow_contract(name):
    assert validate_file(FIXTURES / name) == []


def test_static_missing_field_reported():
    data = json.loads((FIXTURES / "static.json").read_text(encoding="utf-8"))
    del data["permissions"]
    errs = validate_static(data)
    assert any("permissions" in e for e in errs)


def test_ioc_without_evidence_rejected():
    data = json.loads((FIXTURES / "iocs.json").read_text(encoding="utf-8"))
    data["iocs"][0]["evidence"] = []
    errs = validate_iocs(data)
    assert any("evidence" in e for e in errs)


def test_non_utc_timestamp_rejected():
    data = json.loads((FIXTURES / "static.json").read_text(encoding="utf-8"))
    data["generated_at_utc"] = "2026-12-11 15:31:00+07:00"
    assert any("UTC" in e for e in validate_static(data))
