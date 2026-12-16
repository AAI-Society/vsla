"""The requirement-to-test table in spec/v1.0/conformance.md must say what the tests cite: every id marked "not yet tested" is
cited by no test, every other id is cited by the tests the table names, and every id of requirements.md has a row.
(A row's test column lists test functions whose name or docstring cites the id; the negative-vector column lists the
vectors whose `violates` names it.)"""

import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CITE = re.compile(r"VSLA-([FPV])-(\d+)|\b([FPV])-(\d+)\b")


def requirement_ids():
    text = (ROOT / "spec" / "v1.0" / "requirements.md").read_text()
    return sorted(set(re.findall(r"^\| (VSLA-[FPV]-\d+) \|", text, re.M)), key=lambda i: (i[5], int(i.split("-")[2])))


def citations():
    """{requirement id: sorted test function names that cite it in their name or docstring}."""
    out = {}
    for f in sorted((ROOT / "tests").glob("test_*.py")):
        for node in ast.walk(ast.parse(f.read_text())):
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                for m in CITE.finditer(node.name.replace("_", " ") + "\n" + (ast.get_docstring(node) or "")):
                    rid = f"VSLA-{m.group(1) or m.group(3)}-{m.group(2) or m.group(4)}"
                    out.setdefault(rid, set()).add(node.name)
    return {k: sorted(v) for k, v in out.items()}


def vector_ids():
    out = {}
    for d in json.loads((ROOT / "schema" / "negative" / "vectors.json").read_text())["vectors"]:
        for rid in d["violates"]:
            out.setdefault(rid, []).append(d["id"])
    return out


def table_rows():
    rows = {}
    text = (ROOT / "spec" / "v1.0" / "conformance.md").read_text()
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("| VSLA-") and len(cells) == 6:
            rows[cells[0]] = cells
    return rows


def test_every_requirement_has_a_traceability_row():
    assert len(requirement_ids()) == 52
    assert set(table_rows()) == set(requirement_ids())


def test_traceability_table_matches_the_tests():
    cited, vectors = citations(), vector_ids()
    for rid, cells in table_rows().items():
        names = [n.strip().strip("`") for n in cells[3].split(",") if n.strip() and n.strip() != "none"]
        vecs = [n.strip() for n in cells[4].split(",") if n.strip() and n.strip() != "none"]
        assert names == cited.get(rid, []), f"{rid}: table lists {names}, tests cite {cited.get(rid, [])}"
        assert vecs == vectors.get(rid, []), f"{rid}: table lists {vecs}, vectors name {vectors.get(rid, [])}"
        assert (cells[5].startswith("not yet tested")) == (not names and not vecs), f"{rid}: status {cells[5]!r}"
