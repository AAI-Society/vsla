"""VSLA: Supply-chain Levels for Machine-to-Machine Vulnerability Disclosure. Reference verifier and helpers."""
from importlib.metadata import PackageNotFoundError, version

from .verifier import Keyring, Result, main, verify

try:
    __version__ = version("vsla")
except PackageNotFoundError:  # running from a source checkout without an install
    __version__ = "1.0.0"

__all__ = ["Keyring", "Result", "verify", "main", "__version__"]
