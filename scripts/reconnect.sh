#!/bin/sh
set -eu

SOCKET="${RPKG_ADMIN_SOCKET:-}"
PORT="${RPKG_ADMIN_PORT:-9124}"
LISTEN="127.0.0.1:${PORT}"

run_cli() {
  if [ -n "${SOCKET}" ]; then
    exec "$@" --reconnect --socket "${SOCKET}"
  else
    exec "$@" --reconnect --listen "${LISTEN}"
  fi
}

if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has ssh-tunnel >/dev/null 2>&1; then
  run_cli "$RPKG_DEP_BIN" ssh-tunnel
fi
if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has ssh-tunnel >/dev/null 2>&1; then
  run_cli "$RPKG_BUILTIN_BOX" --applet ssh-tunnel
fi
if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has ssh-tunnel >/dev/null 2>&1; then
  run_cli "$RPKG_SHARED_BOX" ssh-tunnel
fi

BIN="${RPKG_RUNTIME_DIR:-/tmp/zteplus-ssh-tunnel}/ssh-tunnel"
if [ ! -x "${BIN}" ]; then
  echo "ssh-tunnel: 服务尚未运行，请先启动插件" >&2
  exit 1
fi
run_cli "${BIN}"
