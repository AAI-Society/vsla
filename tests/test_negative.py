"""Negative vectors (schema/negative/): each descriptor names the requirement it violates and the level or failed check a
conformant verifier reports. The signed material is built into a temp directory with fresh throwaway keys; the committed
file holds key-independent descriptors only, and this test checks that it matches the generator.

Requirement ids pinned here through the vectors: see `violates` in schema/negative/vectors.json (VSLA-F-1 to F-6, F-8, F-9,
F-10, F-11, F-13, F-19, VSLA-P-2, P-4, P-7, P-8, P-9, VSLA-V-1 to V-6)."""

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import make_negative as mn  # noqa: E402

COMMITTED = ROOT / "schema" / "negative" / "vectors.json"
IDS = [d["id"] for d in mn.DESCRIPTORS]


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("negative")
    mn.build(out)
    return out


def test_committed_descriptors_match_the_generator():
    """The committed file is deterministic and key-independent: regenerating it gives the same bytes."""
    assert json.loads(COMMITTED.read_text()) == json.loads(json.dumps({"vectors": mn.DESCRIPTORS}))
    assert COMMITTED.read_text() == json.dumps({"vectors": mn.DESCRIPTORS}, indent=1, sort_keys=True) + "\n"
    assert "ed25519:" not in COMMITTED.read_text() and "signature" not in COMMITTED.read_text()


def test_every_vector_names_real_requirements_and_an_expectation():
    known = set(re.findall(r"VSLA-[FPV]-\d+", (ROOT / "spec" / "v1.0" / "requirements.md").read_text()))
    assert len(IDS) == len(set(IDS))
    for d in mn.DESCRIPTORS:
        assert d["violates"] and set(d["violates"]) <= known, d["id"]
        assert d["expect"]["verified"] in (0, 1, 2) and d["signing"] in ("pinned", "unpinned", "tampered", "original")


@pytest.mark.parametrize("vid", IDS)
def test_verifier_rejects_negative_vector(built, vid):
    d = next(x for x in mn.DESCRIPTORS if x["id"] == vid)
    assert mn.misses(built, d) == []
    assert mn.run_vector(built, d).verified < int(d["base"][-1]), f"{vid} must verify below the level its base example verifies at"
