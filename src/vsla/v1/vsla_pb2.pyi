from google.protobuf.internal import containers as _containers
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class PublicKeysRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class PublicKeysResponse(_message.Message):
    __slots__ = ("keyring_json",)
    KEYRING_JSON_FIELD_NUMBER: _ClassVar[int]
    keyring_json: bytes
    def __init__(self, keyring_json: _Optional[bytes] = ...) -> None: ...

class BuildTranscriptRequest(_message.Message):
    __slots__ = ("leaves_json",)
    LEAVES_JSON_FIELD_NUMBER: _ClassVar[int]
    leaves_json: _containers.RepeatedScalarFieldContainer[bytes]
    def __init__(self, leaves_json: _Optional[_Iterable[bytes]] = ...) -> None: ...

class BuildTranscriptResponse(_message.Message):
    __slots__ = ("root", "count")
    ROOT_FIELD_NUMBER: _ClassVar[int]
    COUNT_FIELD_NUMBER: _ClassVar[int]
    root: str
    count: int
    def __init__(self, root: _Optional[str] = ..., count: _Optional[int] = ...) -> None: ...

class InclusionProofRequest(_message.Message):
    __slots__ = ("leaves_json", "index")
    LEAVES_JSON_FIELD_NUMBER: _ClassVar[int]
    INDEX_FIELD_NUMBER: _ClassVar[int]
    leaves_json: _containers.RepeatedScalarFieldContainer[bytes]
    index: int
    def __init__(self, leaves_json: _Optional[_Iterable[bytes]] = ..., index: _Optional[int] = ...) -> None: ...

class ProofStep(_message.Message):
    __slots__ = ("side", "hash")
    SIDE_FIELD_NUMBER: _ClassVar[int]
    HASH_FIELD_NUMBER: _ClassVar[int]
    side: str
    hash: str
    def __init__(self, side: _Optional[str] = ..., hash: _Optional[str] = ...) -> None: ...

class InclusionProofResponse(_message.Message):
    __slots__ = ("root", "path")
    ROOT_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    root: str
    path: _containers.RepeatedCompositeFieldContainer[ProofStep]
    def __init__(self, root: _Optional[str] = ..., path: _Optional[_Iterable[_Union[ProofStep, _Mapping]]] = ...) -> None: ...

class BuildStatementRequest(_message.Message):
    __slots__ = ("subject_json", "predicate_json")
    SUBJECT_JSON_FIELD_NUMBER: _ClassVar[int]
    PREDICATE_JSON_FIELD_NUMBER: _ClassVar[int]
    subject_json: bytes
    predicate_json: bytes
    def __init__(self, subject_json: _Optional[bytes] = ..., predicate_json: _Optional[bytes] = ...) -> None: ...

class BuildStatementResponse(_message.Message):
    __slots__ = ("statement_json", "digest", "schema_valid", "schema_detail")
    STATEMENT_JSON_FIELD_NUMBER: _ClassVar[int]
    DIGEST_FIELD_NUMBER: _ClassVar[int]
    SCHEMA_VALID_FIELD_NUMBER: _ClassVar[int]
    SCHEMA_DETAIL_FIELD_NUMBER: _ClassVar[int]
    statement_json: bytes
    digest: str
    schema_valid: bool
    schema_detail: str
    def __init__(self, statement_json: _Optional[bytes] = ..., digest: _Optional[str] = ..., schema_valid: _Optional[bool] = ..., schema_detail: _Optional[str] = ...) -> None: ...

class SignRequest(_message.Message):
    __slots__ = ("statement_json", "key_ids")
    STATEMENT_JSON_FIELD_NUMBER: _ClassVar[int]
    KEY_IDS_FIELD_NUMBER: _ClassVar[int]
    statement_json: bytes
    key_ids: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, statement_json: _Optional[bytes] = ..., key_ids: _Optional[_Iterable[str]] = ...) -> None: ...

class SignResponse(_message.Message):
    __slots__ = ("envelope_json",)
    ENVELOPE_JSON_FIELD_NUMBER: _ClassVar[int]
    envelope_json: bytes
    def __init__(self, envelope_json: _Optional[bytes] = ...) -> None: ...

class VerifyRequest(_message.Message):
    __slots__ = ("envelope_json", "keyring_json", "expectations_json", "report_json", "leaves_json", "receipt_json", "reexecution_json", "ledger_json", "expected_intake", "platform_key", "require_anchor", "require_leaves", "floor", "now_days")
    ENVELOPE_JSON_FIELD_NUMBER: _ClassVar[int]
    KEYRING_JSON_FIELD_NUMBER: _ClassVar[int]
    EXPECTATIONS_JSON_FIELD_NUMBER: _ClassVar[int]
    REPORT_JSON_FIELD_NUMBER: _ClassVar[int]
    LEAVES_JSON_FIELD_NUMBER: _ClassVar[int]
    RECEIPT_JSON_FIELD_NUMBER: _ClassVar[int]
    REEXECUTION_JSON_FIELD_NUMBER: _ClassVar[int]
    LEDGER_JSON_FIELD_NUMBER: _ClassVar[int]
    EXPECTED_INTAKE_FIELD_NUMBER: _ClassVar[int]
    PLATFORM_KEY_FIELD_NUMBER: _ClassVar[int]
    REQUIRE_ANCHOR_FIELD_NUMBER: _ClassVar[int]
    REQUIRE_LEAVES_FIELD_NUMBER: _ClassVar[int]
    FLOOR_FIELD_NUMBER: _ClassVar[int]
    NOW_DAYS_FIELD_NUMBER: _ClassVar[int]
    envelope_json: bytes
    keyring_json: bytes
    expectations_json: bytes
    report_json: bytes
    leaves_json: bytes
    receipt_json: bytes
    reexecution_json: bytes
    ledger_json: bytes
    expected_intake: str
    platform_key: str
    require_anchor: bool
    require_leaves: bool
    floor: float
    now_days: float
    def __init__(self, envelope_json: _Optional[bytes] = ..., keyring_json: _Optional[bytes] = ..., expectations_json: _Optional[bytes] = ..., report_json: _Optional[bytes] = ..., leaves_json: _Optional[bytes] = ..., receipt_json: _Optional[bytes] = ..., reexecution_json: _Optional[bytes] = ..., ledger_json: _Optional[bytes] = ..., expected_intake: _Optional[str] = ..., platform_key: _Optional[str] = ..., require_anchor: _Optional[bool] = ..., require_leaves: _Optional[bool] = ..., floor: _Optional[float] = ..., now_days: _Optional[float] = ...) -> None: ...

class VerifyResponse(_message.Message):
    __slots__ = ("claimed", "verified", "track", "summary", "result_json")
    CLAIMED_FIELD_NUMBER: _ClassVar[int]
    VERIFIED_FIELD_NUMBER: _ClassVar[int]
    TRACK_FIELD_NUMBER: _ClassVar[int]
    SUMMARY_FIELD_NUMBER: _ClassVar[int]
    RESULT_JSON_FIELD_NUMBER: _ClassVar[int]
    claimed: int
    verified: int
    track: str
    summary: str
    result_json: bytes
    def __init__(self, claimed: _Optional[int] = ..., verified: _Optional[int] = ..., track: _Optional[str] = ..., summary: _Optional[str] = ..., result_json: _Optional[bytes] = ...) -> None: ...

class TrustScoreRequest(_message.Message):
    __slots__ = ("entries_json", "now_days")
    ENTRIES_JSON_FIELD_NUMBER: _ClassVar[int]
    NOW_DAYS_FIELD_NUMBER: _ClassVar[int]
    entries_json: bytes
    now_days: float
    def __init__(self, entries_json: _Optional[bytes] = ..., now_days: _Optional[float] = ...) -> None: ...

class TrustScoreResponse(_message.Message):
    __slots__ = ("score_json", "meets_floor", "floor_detail")
    SCORE_JSON_FIELD_NUMBER: _ClassVar[int]
    MEETS_FLOOR_FIELD_NUMBER: _ClassVar[int]
    FLOOR_DETAIL_FIELD_NUMBER: _ClassVar[int]
    score_json: bytes
    meets_floor: bool
    floor_detail: str
    def __init__(self, score_json: _Optional[bytes] = ..., meets_floor: _Optional[bool] = ..., floor_detail: _Optional[str] = ...) -> None: ...
