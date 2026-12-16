"""The VSLA gRPC service (proto/vsla/v1/vsla.proto): the producer operations (transcript, statement, signing) and the
receiver operations (verification, trust score), as one process other languages call through generated stubs.

Needs the `grpc` extra: pip install "vsla[grpc]". Start it with `vsla-serve`.

The service holds signing keys and never accepts one. Sign is limited to finder keys and to statements whose
finder.publicKey is the key being used, so a caller cannot make the server sign for another identity.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import stat
import sys
from concurrent import futures
from pathlib import Path
from typing import Any

import grpc
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from . import verifier as v
from .v1 import vsla_pb2 as pb
from .v1 import vsla_pb2_grpc as rpc

MAX_MESSAGE = 16 * 1024 * 1024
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


def _j(data: bytes, what: str, context: grpc.ServicerContext) -> Any:
    try:
        return json.loads(data)
    except (ValueError, UnicodeDecodeError):
        context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"{what} is not valid JSON")


def _opt(data: bytes, what: str, context: grpc.ServicerContext) -> Any:
    return _j(data, what, context) if data else None


def _out(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


class VslaService(rpc.VslaServicer):
    def __init__(self, keystore: Keystore) -> None:
        self._keys = keystore

    def PublicKeys(self, request: pb.PublicKeysRequest, context: grpc.ServicerContext) -> pb.PublicKeysResponse:
        return pb.PublicKeysResponse(keyring_json=_out(self._keys.public_keyring()))

    def BuildTranscript(self, request: pb.BuildTranscriptRequest, context: grpc.ServicerContext) -> pb.BuildTranscriptResponse:
        leaves = [_j(x, "a leaf", context) for x in request.leaves_json]
        return pb.BuildTranscriptResponse(root=v.merkle_root(v.transcript_leaves(leaves)), count=len(leaves))

    def InclusionProof(self, request: pb.InclusionProofRequest, context: grpc.ServicerContext) -> pb.InclusionProofResponse:
        leaves = v.transcript_leaves([_j(x, "a leaf", context) for x in request.leaves_json])
        if request.index >= len(leaves):
            context.abort(grpc.StatusCode.OUT_OF_RANGE, "index is past the last leaf")
        return pb.InclusionProofResponse(root=v.merkle_root(leaves),
                                         path=[pb.ProofStep(side=s, hash=h) for s, h in v.inclusion_proof(leaves, request.index)])

    def BuildStatement(self, request: pb.BuildStatementRequest, context: grpc.ServicerContext) -> pb.BuildStatementResponse:
        subject = _j(request.subject_json, "subject", context)
        predicate = _j(request.predicate_json, "predicate", context)
        if not isinstance(subject, list) or not isinstance(predicate, dict):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "subject must be a JSON array and predicate a JSON object")
        ok, detail = v._schema_ok(predicate)
        body = v.canonical(v.statement(subject, predicate))
        return pb.BuildStatementResponse(statement_json=body, digest=v.sha256_hex(body), schema_valid=ok, schema_detail=detail)

    def Sign(self, request: pb.SignRequest, context: grpc.ServicerContext) -> pb.SignResponse:
        stmt = _j(request.statement_json, "statement", context)
        ids = list(request.key_ids)
        if not ids:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "at least one key id is required")
        if any(not k.startswith("finder:") for k in ids):
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "this service signs only with finder keys")
        keys = [(k, self._keys.get(k)) for k in ids]
        missing = [k for k, key in keys if key is None]
        if missing:
            context.abort(grpc.StatusCode.NOT_FOUND, f"no such key: {missing[0]}")
        try:
            declared = stmt["predicate"]["finder"]["publicKey"]
            if stmt["_type"] != v.STATEMENT_TYPE or stmt["predicateType"] != v.PREDICATE_TYPE:
                raise KeyError
        except (KeyError, TypeError):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "not a VSLA statement with a finder public key")
        if declared != "ed25519:" + v.public_hex(keys[0][1].public_key()):
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "finder.publicKey is not the public key of the first key id")
        ok, detail = v._schema_ok(stmt["predicate"])
        if not ok:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, detail)
        return pb.SignResponse(envelope_json=_out(v.sign_envelope(stmt, [(k, key) for k, key in keys])))

    def Verify(self, request: pb.VerifyRequest, context: grpc.ServicerContext) -> pb.VerifyResponse:
        env = _j(request.envelope_json, "envelope", context)
        try:
            ring = v.Keyring(_j(request.keyring_json, "keyring", context))
        except (ValueError, KeyError, TypeError) as e:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"keyring: {e}")
        res = v.verify(
            env, ring, expectations=_opt(request.expectations_json, "expectations", context), report=_opt(request.report_json, "report", context),
            leaves=_opt(request.leaves_json, "leaves", context), require_leaves=request.require_leaves, expected_intake=request.expected_intake or None,
            platform_key=request.platform_key or None, receipt=_opt(request.receipt_json, "receipt", context),
            reexecution=_opt(request.reexecution_json, "reexecution", context), ledger_entries=_opt(request.ledger_json, "ledger", context),
            floor=request.floor or 0.6, quote_verifier=v.signed_quote_verifier(ring), require_anchor=request.require_anchor,
            now_days=request.now_days if request.HasField("now_days") else None)
        return pb.VerifyResponse(claimed=res.claimed, verified=res.verified, track=res.track, summary=res.summary(), result_json=_out(res.to_dict()))

    def TrustScore(self, request: pb.TrustScoreRequest, context: grpc.ServicerContext) -> pb.TrustScoreResponse:
        entries = _j(request.entries_json, "entries", context)
        score = v.trust_score(entries, now_days=request.now_days if request.HasField("now_days") else None)
        ok, detail = v.meets_floor(score)
        return pb.TrustScoreResponse(score_json=_out(score), meets_floor=ok, floor_detail=detail)


def _is_loopback(host: str) -> bool:
    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def serve(keystore: Keystore, address: str = "127.0.0.1:0", *, tls: tuple[bytes, bytes] | None = None, workers: int = 8) -> tuple[grpc.Server, int]:
    """Start the service and return (server, bound port). Without TLS the address must be loopback: the service
    signs, so a plaintext listener on a routable interface is refused."""
    host = address.rsplit(":", 1)[0]
    if tls is None and not _is_loopback(host):
        raise ValueError(f"refusing a plaintext listener on {host}: pass tls=(certificate, key) or listen on loopback")
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=workers),
                         options=[("grpc.max_receive_message_length", MAX_MESSAGE), ("grpc.max_send_message_length", MAX_MESSAGE)])
    rpc.add_VslaServicer_to_server(VslaService(keystore), server)
    port = server.add_secure_port(address, grpc.ssl_server_credentials([(tls[1], tls[0])])) if tls else server.add_insecure_port(address)
    server.start()
    return server, port


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the VSLA gRPC service.")
    ap.add_argument("--keys", required=True, help="keystore JSON (mode 600). Create one with --init-key.")
    ap.add_argument("--init-key", action="append", metavar="KEYID", help="create --keys with these finder key ids (for example finder:agent:researcher-1), print the public keyring and exit")
    ap.add_argument("--listen", default="127.0.0.1:50051")
    ap.add_argument("--tls-cert", help="PEM certificate chain; required with --tls-key to listen beyond loopback")
    ap.add_argument("--tls-key", help="PEM private key")
    a = ap.parse_args(argv)
    if a.init_key:
        ks = Keystore.generate(a.init_key)
        ks.save(a.keys)
        print(json.dumps(ks.public_keyring(), indent=2))
        return 0
    tls = (Path(a.tls_cert).read_bytes(), Path(a.tls_key).read_bytes()) if a.tls_cert and a.tls_key else None
    server, port = serve(Keystore.load(a.keys), a.listen, tls=tls)
    print(f"vsla service listening on port {port}{' (TLS)' if tls else ''}", file=sys.stderr)
    server.wait_for_termination()
    return 0


if __name__ == "__main__":
    sys.exit(main())
