#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Start a disposable GUAC backend, ingest the Syft SBOM, verify it, then stop.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

if [[ ! -x "$ROOT/.tools/guacgql" || ! -x "$ROOT/.tools/guacone" ]]; then
  echo "Missing GUAC binaries. Download guacgql and guacone from the GUAC v1.1.0 release." >&2
  exit 1
fi

"$ROOT/.tools/guacgql" --gql-backend keyvalue --gql-listen-port 18787 > guac-server.log 2>&1 &
SERVER_PID=$!
trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 30); do
  if curl -s http://127.0.0.1:18787/query >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

"$ROOT/.tools/guacone" collect \
  --gql-addr http://127.0.0.1:18787/query \
  files "$ROOT/sbom-guac.cdx.json" > guac-ingest.log 2>&1

python3 "$ROOT/guac_verify.py"
