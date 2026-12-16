"""The Python SDK for the VSLA gRPC service. Other languages generate a client from proto/vsla/v1/vsla.proto.

    from vsla.client import Client
    with Client("localhost:50051") as c:
        built = c.build_statement(subject, predicate)       # canonical, schema-checked
        envelope = c.sign(built.statement, ["finder:agent:researcher-1"])
        result = c.verify(envelope, keyring, report=report, leaves=leaves)
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import grpc

from .v1 import vsla_pb2 as pb
from .v1 import vsla_pb2_grpc as rpc


def _b(obj: Any) -> bytes:
    return obj if isinstance(obj, bytes) else json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


@dataclass(frozen=True)
class BuiltStatement:
    statement: bytes       # canonical JSON
    digest: str            # hex SHA-256 of the statement
    schema_valid: bool
    schema_detail: str


@dataclass(frozen=True)
class VerifyResult:
    claimed: int
    verified: int
    track: str
    summary: str
    detail: dict[str, Any]  # the full result: levels, pillars and every check


class Client:
    def __init__(self, target: str, *, credentials: grpc.ChannelCredentials | None = None, timeout: float = 30.0) -> None:
        opts = [("grpc.max_receive_message_length", 16 * 1024 * 1024), ("grpc.max_send_message_length", 16 * 1024 * 1024)]
        self._channel = grpc.secure_channel(target, credentials, options=opts) if credentials else grpc.insecure_channel(target, options=opts)
        self._stub = rpc.VslaStub(self._channel)
        self._timeout = timeout

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._channel.close()

    def public_keys(self) -> dict[str, str]:
        return json.loads(self._stub.PublicKeys(pb.PublicKeysRequest(), timeout=self._timeout).keyring_json)

    def build_transcript(self, leaves: list[dict[str, Any]]) -> tuple[str, int]:
        r = self._stub.BuildTranscript(pb.BuildTranscriptRequest(leaves_json=[_b(x) for x in leaves]), timeout=self._timeout)
        return r.root, r.count

    def inclusion_proof(self, leaves: list[dict[str, Any]], index: int) -> tuple[str, list[tuple[str, str]]]:
        r = self._stub.InclusionProof(pb.InclusionProofRequest(leaves_json=[_b(x) for x in leaves], index=index), timeout=self._timeout)
        return r.root, [(s.side, s.hash) for s in r.path]

    def build_statement(self, subject: list[dict[str, Any]], predicate: dict[str, Any]) -> BuiltStatement:
        r = self._stub.BuildStatement(pb.BuildStatementRequest(subject_json=_b(subject), predicate_json=_b(predicate)), timeout=self._timeout)
        return BuiltStatement(r.statement_json, r.digest, r.schema_valid, r.schema_detail)

    def sign(self, statement: bytes | dict[str, Any], key_ids: list[str]) -> dict[str, Any]:
        r = self._stub.Sign(pb.SignRequest(statement_json=_b(statement), key_ids=key_ids), timeout=self._timeout)
        return json.loads(r.envelope_json)

    def verify(self, envelope: dict[str, Any], keyring: dict[str, Any], *, expectations: Any = None, report: Any = None, leaves: Any = None,
               receipt: Any = None, reexecution: Any = None, ledger: Any = None, expected_intake: str = "", platform_key: str = "",
               require_anchor: bool = False, require_leaves: bool = False, floor: float = 0.0, now_days: float | None = None) -> VerifyResult:
        req = pb.VerifyRequest(
            envelope_json=_b(envelope), keyring_json=_b(keyring), expectations_json=_b(expectations) if expectations is not None else b"",
            report_json=_b(report) if report is not None else b"", leaves_json=_b(leaves) if leaves is not None else b"",
            receipt_json=_b(receipt) if receipt is not None else b"", reexecution_json=_b(reexecution) if reexecution is not None else b"",
            ledger_json=_b(ledger) if ledger is not None else b"", expected_intake=expected_intake, platform_key=platform_key,
            require_anchor=require_anchor, require_leaves=require_leaves, floor=floor)
        if now_days is not None:
            req.now_days = now_days
        r = self._stub.Verify(req, timeout=self._timeout)
        return VerifyResult(r.claimed, r.verified, r.track, r.summary, json.loads(r.result_json))

    def trust_score(self, entries: list[dict[str, Any]], *, now_days: float | None = None) -> tuple[dict[str, Any], bool, str]:
        req = pb.TrustScoreRequest(entries_json=_b(entries))
        if now_days is not None:
            req.now_days = now_days
        r = self._stub.TrustScore(req, timeout=self._timeout)
        return json.loads(r.score_json), r.meets_floor, r.floor_detail
