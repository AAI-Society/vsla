"""Signing keys by key id, on disk as a JSON object readable by its owner only."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from . import verifier as v

_SEED_PREFIX = "ed25519-seed:"


class Keystore:
    """Signing keys by key id. On disk: a JSON object {keyid: "ed25519-seed:<64 hex>"}, readable by its owner only."""

    def __init__(self, keys: dict[str, Ed25519PrivateKey] | None = None) -> None:
        self._keys = dict(keys or {})

    @classmethod
    def generate(cls, key_ids: list[str]) -> Keystore:
        return cls({k: Ed25519PrivateKey.generate() for k in key_ids})

    @classmethod
    def load(cls, path: str | Path) -> Keystore:
        p = Path(path)
        if p.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise PermissionError(f"{p} is readable by group or others; chmod 600 it")
        raw = json.loads(p.read_text())
        keys = {}
        for kid, seed in raw.items():
            if not isinstance(seed, str) or not seed.startswith(_SEED_PREFIX):
                raise ValueError(f"{kid}: expected '{_SEED_PREFIX}<hex>'")
            keys[kid] = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed.removeprefix(_SEED_PREFIX)))
        return cls(keys)

    def save(self, path: str | Path) -> None:
        body = {k: _SEED_PREFIX + key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex() for k, key in self._keys.items()}
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(body, f, indent=2)

    def get(self, key_id: str) -> Ed25519PrivateKey | None:
        return self._keys.get(key_id)

    def public_keyring(self) -> dict[str, str]:
        return {k: "ed25519:" + v.public_hex(key.public_key()) for k, key in self._keys.items()}
