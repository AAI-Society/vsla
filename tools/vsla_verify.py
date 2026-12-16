"""Command-line entry point for the reference verifier.

The verifier lives in the package `vsla` (src/vsla/verifier.py). This file keeps `python tools/vsla_verify.py ...` and
`import vsla_verify` working from a checkout, with or without an installed package.
"""
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent.parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import vsla.verifier as _verify  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(_verify.main())

sys.modules[__name__] = _verify
