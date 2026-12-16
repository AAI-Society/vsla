"""The package installs with its schema and the version agrees with pyproject.toml."""
import tomllib
from pathlib import Path

import vsla
import vsla.verifier as verify_module

ROOT = Path(__file__).resolve().parent.parent


def test_version_matches_pyproject():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert vsla.__version__ == project["version"]


def test_schema_is_found_and_parses():
    import json
    schema = json.loads(verify_module.SCHEMA_PATH.read_text())
    assert schema.get("type") == "object" or "properties" in schema or "$schema" in schema


def test_public_api():
    assert callable(vsla.verify) and callable(vsla.main)
    assert vsla.Keyring is verify_module.Keyring
