#!/usr/bin/env bash
# Builds the 20 negative vectors with the generator (throwaway keys), verifies each with this verifier at
# 2026-10-30T14:00:00Z and compares the result with the descriptors in schema/negative/vectors.json.
# Needs the vsla package (for the generator): pip install -e .
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
(cd "$HERE" && go build -o vslaverify .)
python "$ROOT/tools/make_negative.py" "$OUT" >/dev/null
"$HERE/vslaverify" --run-negative "$OUT/vectors" "$ROOT/schema/negative/vectors.json" --now 2026-10-30T14:00:00Z
