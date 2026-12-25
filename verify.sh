#!/usr/bin/env bash
# Offline verification: Go race tests, shell/JS syntax, thin-shell guard, reproducible double-pack, and dual verification.
set -euo pipefail
umask 077

export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOTELEMETRY=off

PLUGIN_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="${ZTEPLUS_ROOT:-/Users/mio/Projects/zteplus}"
if [[ ! -d "${REPO_ROOT}/src/zteplus/cmd/rpkg" ]]; then
  ALT_ROOT="$(cd "${PLUGIN_DIR}/../.." && pwd)"
  if [[ -d "${ALT_ROOT}/src/zteplus/cmd/rpkg" ]]; then
    REPO_ROOT="${ALT_ROOT}"
  fi
fi
VERIFY_PY="${REPO_ROOT}/tools/verify_rpkg.py"
if [[ ! -f "${VERIFY_PY}" ]]; then
  VERIFY_PY="${PLUGIN_DIR}/tools/verify_rpkg.py"
fi
PYTHON="$(command -v python3)"
SCRATCH="$(mktemp -d)"
trap 'rm -rf -- "${SCRATCH}"' EXIT

echo "[1/4] Checking shell and JS syntax..."
for script in "${PLUGIN_DIR}/bin/run.sh" "${PLUGIN_DIR}"/scripts/*.sh; do
  sh -n "$script"
done
for script in "${PLUGIN_DIR}/pack.sh" "${PLUGIN_DIR}/verify.sh"; do
  bash -n "$script"
done
if command -v node >/dev/null 2>&1; then
  node --check "${PLUGIN_DIR}/applet/web/app.js"
fi

echo "[2/4] Running offline Go tests with -race..."
(
  cd "${PLUGIN_DIR}"
  test -z "$(gofmt -l .)"
  go vet ./...
  CGO_ENABLED=1 go test -race -count=1 ./...
)

# Thin-shell guard: without box env vars or bin/ssh-tunnel.xz, run.sh must fail cleanly.
mkdir -p "${SCRATCH}/thin/bin" "${SCRATCH}/thin-data" "${SCRATCH}/thin-run"
cp "${PLUGIN_DIR}/bin/run.sh" "${SCRATCH}/thin/bin/"
if RPKG_PKG_DIR="${SCRATCH}/thin" RPKG_DATA_DIR="${SCRATCH}/thin-data" RPKG_RUNTIME_DIR="${SCRATCH}/thin-run" \
  sh "${SCRATCH}/thin/bin/run.sh" >/dev/null 2>&1; then
  echo "run.sh unexpectedly succeeded without payload or shared box" >&2
  exit 1
fi

echo "[3/4] Packing both variants twice to verify deterministic reproducibility..."
(
  cd "${REPO_ROOT}/src/zteplus"
  go build -trimpath -buildvcs=false -o "${SCRATCH}/rpkg" ./cmd/rpkg
)
"${SCRATCH}/rpkg" keygen -key "${SCRATCH}/test.key" -pub "${SCRATCH}/test.pub" >/dev/null

mkdir -p "${SCRATCH}/out-1" "${SCRATCH}/out-2"
RPKG_SIGN_KEY="${SCRATCH}/test.key" RPKG_PUB_KEY="${SCRATCH}/test.pub" \
  ZTEPLUS_ROOT="${REPO_ROOT}" bash "${PLUGIN_DIR}/pack.sh" --variant both --out-dir "${SCRATCH}/out-1"
RPKG_SIGN_KEY="${SCRATCH}/test.key" RPKG_PUB_KEY="${SCRATCH}/test.pub" \
  ZTEPLUS_ROOT="${REPO_ROOT}" bash "${PLUGIN_DIR}/pack.sh" --variant both --out-dir "${SCRATCH}/out-2"

VERSION="$("${PYTHON}" -I -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "${PLUGIN_DIR}/manifest.json")"
for name in "ssh-tunnel-${VERSION}-arm64.rpkg" "ssh-tunnel-${VERSION}-arm64-shared.rpkg"; do
  cmp "${SCRATCH}/out-1/${name}" "${SCRATCH}/out-2/${name}"
  "${SCRATCH}/rpkg" verify -in "${SCRATCH}/out-1/${name}" -pub "${SCRATCH}/test.pub" > "${SCRATCH}/go-${name}.json"
  env -i HOME="${SCRATCH}" PATH='' "${PYTHON}" -I -B -S \
    "${VERIFY_PY}" --pub "${SCRATCH}/test.pub" --in "${SCRATCH}/out-1/${name}" \
    > "${SCRATCH}/py-${name}.json"
done

echo "[4/4] Cross-checking Go and Python verifiers..."
"${PYTHON}" -I -B -S - "${SCRATCH}" "${VERSION}" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
ver = sys.argv[2]
for name, want_optional in (
    (f"ssh-tunnel-{ver}-arm64.rpkg", True),
    (f"ssh-tunnel-{ver}-arm64-shared.rpkg", False),
):
    pkg = root / "out-1" / name
    digest = hashlib.sha256(pkg.read_bytes()).hexdigest()
    go_rep = json.loads((root / f"go-{name}.json").read_bytes())
    py_rep = json.loads((root / f"py-{name}.json").read_bytes())
    if (go_rep["manifest"]["id"], go_rep["manifest"]["arch"], go_rep["package_sha256"], go_rep["signature_status"]) != (
        "ssh-tunnel", "arm64", digest, "verified"
    ):
        raise SystemExit(f"Go verify mismatch for {name}")
    if (py_rep["id"], py_rep["arch"], py_rep["package_sha256"], py_rep["signature_status"]) != (
        "ssh-tunnel", "arm64", digest, "verified"
    ):
        raise SystemExit(f"Python verify mismatch for {name}")
    req = go_rep["manifest"].get("requires_pkg") or {}
    if req.get("id") != "zteplus-box" or bool(req.get("optional")) != want_optional:
        raise SystemExit(f"Unexpected requires_pkg in {name}: {req}")
    print(f"Verified {name}: {pkg.stat().st_size} B, SHA-256 {digest}")
PY
