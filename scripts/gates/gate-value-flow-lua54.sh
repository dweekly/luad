#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
RESULT_DIR="${1:-$(mktemp -d)}"
SPEC_FILE="${ROOT_DIR}/tests/gates/gate-value-flow-lua54.json"

cd "${ROOT_DIR}"
echo "==> Running bounded Lua 5.4 callee, argument origin, call relation and query gate"
mkdir -p "${RESULT_DIR}"

# The query test runs the program itself.
cargo build -p luad-cli --bin luad --locked
cargo run -p luad-oracle --bin run_gate -- \
  --spec "${SPEC_FILE}" \
  --out-dir "${RESULT_DIR}" \
  --require-clean

echo "==> Lua 5.4 callee, argument origin, call relation and query gate passed. Result in ${RESULT_DIR}"
