#!/usr/bin/env bash
# Regenerate the Python stubs from proto/vsla/v1/vsla.proto into src/vsla/v1/. Needs grpcio-tools (pip install -e ".[dev]").
# Other languages: run protoc (or buf) on the same file with that language's plugin.
set -euo pipefail
cd "$(dirname "$0")/.."
python -m grpc_tools.protoc -I proto --python_out=src --grpc_python_out=src --pyi_out=src proto/vsla/v1/vsla.proto
