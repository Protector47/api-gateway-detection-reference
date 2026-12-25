from pathlib import Path

import yaml

from api_gw_detect.cli import main
from api_gw_detect.validate import CATALOG_FIELDS, validate_repo

ROOT = Path(__file__).resolve().parent.parent


def test_validate_passes_with_zero_errors():
    errors, stats = validate_repo(ROOT)
    assert errors == []
    assert stats["detections"] == 30
    assert stats["sigma_rules"] == 15
    assert stats["linked_rules"] == 15
    assert stats["catalog_files"] == 6


def test_validate_cli_exit_code(capsys):
    assert main(["validate"]) == 0
    assert "0 errors" in capsys.readouterr().out


def test_catalog_entries_have_required_fields():
    ids = []
    for path in sorted((ROOT / "catalog" / "detections").glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for entry in data["detections"]:
            for field in CATALOG_FIELDS:
                assert entry.get(field) not in (None, "", []), f"{entry.get('id')} missing {field}"
            ids.append(entry["id"])
    assert ids == [f"APIGW-{n:03d}" for n in range(1, 31)] or sorted(ids) == [f"APIGW-{n:03d}" for n in range(1, 31)]


def test_validate_detects_duplicate_ids(tmp_path):
    import shutil

    shutil.copytree(ROOT / "catalog", tmp_path / "catalog")
    shutil.copytree(ROOT / "rules", tmp_path / "rules")
    target = tmp_path / "catalog" / "detections" / "02_auth_token_abuse.yaml"
    target.write_text(target.read_text(encoding="utf-8").replace("APIGW-007", "APIGW-006"), encoding="utf-8")
    errors, _ = validate_repo(tmp_path)
    assert any("duplicate detection id APIGW-006" in e for e in errors)


def test_validate_detects_missing_sigma_link(tmp_path):
    import shutil

    shutil.copytree(ROOT / "catalog", tmp_path / "catalog")
    shutil.copytree(ROOT / "rules", tmp_path / "rules")
    (tmp_path / "rules" / "sigma" / "apigw_host_header_anomaly.yml").unlink()
    errors, _ = validate_repo(tmp_path)
    assert any("apigw_host_header_anomaly.yml" in e for e in errors)
