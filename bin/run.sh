#!/bin/sh
set -eu

SCRIPT_DIR="${0%/*}"
if [ "${SCRIPT_DIR}" = "$0" ]; then SCRIPT_DIR="."; fi
PKG_DIR="${RPKG_PKG_DIR:-$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)}"
RUNTIME_DIR="${RPKG_RUNTIME_DIR:-/tmp/zteplus-ssh-tunnel}"
DATA_DIR="${RPKG_DATA_DIR:-$PKG_DIR/data}"
LAN_IP="${RPKG_LAN_IP:-192.168.5.1}"
SOCKET="${RPKG_ADMIN_SOCKET:-}"
PORT="${RPKG_ADMIN_PORT:-9124}"
LISTEN="127.0.0.1:${PORT}"

mkdir -p "${RUNTIME_DIR}" "${DATA_DIR}"
export GOMEMLIMIT="${GOMEMLIMIT:-20MiB}" GOMAXPROCS="${GOMAXPROCS:-1}"

run_with_args() {
  if [ -n "${SOCKET}" ]; then
    exec "$@" \
      --socket "${SOCKET}" \
      --data-dir "${DATA_DIR}" \
      --runtime-dir "${RUNTIME_DIR}" \
      --lan-ip "${LAN_IP}"
  else
    exec "$@" \
      --listen "${LISTEN}" \
      --data-dir "${DATA_DIR}" \
      --runtime-dir "${RUNTIME_DIR}" \
      --lan-ip "${LAN_IP}"
  fi
}

# 1. Prefer RPKG v1.1 requires_pkg: zteplus-box runtime binary.
if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has ssh-tunnel >/dev/null 2>&1; then
  run_with_args "$RPKG_DEP_BIN" ssh-tunnel
fi
# 2. Prefer compact host binary with built-in applets.
if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has ssh-tunnel >/dev/null 2>&1; then
  run_with_args "$RPKG_BUILTIN_BOX" --applet ssh-tunnel
fi
# 3. Prefer host-provided shared multi-call binary.
if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has ssh-tunnel >/dev/null 2>&1; then
  run_with_args "$RPKG_SHARED_BOX" ssh-tunnel
fi

# 4. Fallback to standalone bin/ssh-tunnel.xz decompression.
SRC="${PKG_DIR}/bin/ssh-tunnel.xz"
DST="${RUNTIME_DIR}/ssh-tunnel"
STAMP="${RUNTIME_DIR}/ssh-tunnel.stamp"

if [ ! -f "${SRC}" ]; then
  echo "ssh-tunnel: shared runtime unavailable and missing compressed binary ${SRC}" >&2
  exit 1
fi

calc_stamp() {
  for sum in sha256sum cksum md5sum; do
    if line="$("$sum" < "$1" 2>/dev/null)" && [ -n "$line" ]; then
      printf '%s\n' "${line%% *}"
      return 0
    fi
  done
}

try_xz() {
  "$@" "$SRC" > "$TMP" 2>/dev/null && [ -s "$TMP" ]
}

decompress_xz() {
  try_xz xzcat || try_xz xz -dc || try_xz unxz -c ||
    try_xz busybox xzcat || try_xz /lxc/lxclower/bin/busybox xzcat ||
    try_xz /bin/busybox xzcat
}

WANT_STAMP="$(calc_stamp "$SRC")"
CUR_STAMP=""
if [ -f "$STAMP" ]; then
  IFS= read -r CUR_STAMP < "$STAMP" || CUR_STAMP=""
fi

if [ -z "$WANT_STAMP" ] || [ ! -x "$DST" ] || [ ! -s "$DST" ] || [ "$CUR_STAMP" != "$WANT_STAMP" ]; then
  TMP="${DST}.tmp.$$"
  rm -f "$TMP"
  if ! decompress_xz; then
    rm -f "$TMP"
    echo "ssh-tunnel: unable to decompress ${SRC}" >&2
    exit 1
  fi
  chmod 0755 "$TMP"
  mv -f "$TMP" "$DST"
  printf '%s\n' "$WANT_STAMP" > "${STAMP}.tmp.$$"
  mv -f "${STAMP}.tmp.$$" "$STAMP"
fi

run_with_args "${DST}"
