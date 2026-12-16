#!/usr/bin/env bash
# Verifies every example in schema/examples with the full inputs schema/examples/README.md lists,
# at the evaluation instant 2026-10-30T14:00:00Z, and prints claimed/verified per example.
# Column "full": the inputs of the task's CLI (receipt, ledger, reexec, expectations, report, leaves, intake, anchor required).
# Column "+log": the same plus --outcome-log (VSLA-P-18, V-8).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
EX="$ROOT/schema/examples"
NOW="2026-10-30T14:00:00Z"
export PATH="$PATH:/usr/local/go/bin"
(cd "$HERE" && go build -o vslaverify .) || exit 2
BIN="$HERE/vslaverify"

extract() { # JSON -> "claimed=N verified=N E=a I=b N=c"
  sed -E 's/^\{"claimed":([0-9]+),"verified":([0-9]+),"track":"([a-z]*)","levels":\{"evidence":([0-9]+),"identity":([0-9]+),"environment":([0-9]+)\}.*/claimed=\1 verified=\2 track=\3 E\4 I\5 N\6/'
}

printf '%-12s %-34s %s\n' example "full" "+outcome-log"
fail=0
for name in finding-l1 finding-l2 finding-l3 patch-l1 patch-l2 patch-l3; do
  case "$name" in
    finding-*) LEDGER="$EX/ledger.json"; REEXEC="$EX/reexecution.json" ;;
    patch-*)   LEDGER="$EX/ledger-patch.json"; REEXEC="$EX/reexecution-patch.json" ;;
  esac
  ARGS=("$EX/$name.dsse.json" --keyring "$EX/keyring.json" --expectations "$EX/expectations.json"
        --report "$EX/report.json" --leaves "$EX/leaves.json" --ledger "$LEDGER" --reexec "$REEXEC"
        --intake https://cvd.example.org/mcp --platform-key platform:cvd.example.org --require-anchor --now "$NOW")
  if [ -f "$EX/$name.receipt.dsse.json" ]; then ARGS+=(--receipt "$EX/$name.receipt.dsse.json"); fi
  a="$("$BIN" "${ARGS[@]}")"
  b="$("$BIN" "${ARGS[@]}" --outcome-log "$EX/outcome-log.json")"
  ea="$(printf '%s' "$a" | extract)"; eb="$(printf '%s' "$b" | extract)"
  want="${name##*-l}"
  case "$ea" in *"claimed=$want verified=$want "*) ;; *) fail=1 ;; esac
  printf '%-12s %-34s %s\n' "$name" "$ea" "$eb"
done
exit $fail
