#!/usr/bin/env bash
# Run cargo inside a pinned Rust container (the server has no C linker; builds run in Docker by policy).
# Usage: scripts/cargo.sh <cargo args...>   e.g. scripts/cargo.sh test -p caphub-verify
# Docker talks to the HOST daemon, so mounts use host paths (PB_WORKSPACE = $HOST_ROOT on the host).
# PB_WORKSPACE is the folder holding this repository and a signing-box checkout (default: this repository's parent).
# Adapted from signing-box/scripts/cargo.sh: also mounts that signing-box checkout read-only and has git rewrite
# the GitHub URL of signing-box to it, so
# pb-formats (Cargo.toml) builds here without GitHub credentials while Cargo.lock keeps the real GitHub URL for CI.
set -euo pipefail
# PB_CARGO_DIRECT=1: run cargo directly, for callers that already run inside the pinned rust container (the CI
# job container; scripts such as tests/spec/spec-test.sh call this wrapper). Only in a GitHub Actions job
# (GITHUB_ACTIONS=true and CI=true) with no DOCKER_HOST: /.dockerenv is not enough, the agent container has it too
# and running build scripts there would give them the host Docker daemon (security review). Every docker-mode
# option is an error here instead of being silently ignored.
if [ "${PB_CARGO_DIRECT:-}" = 1 ]; then
  if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${CI:-}" != true ] || [ -n "${DOCKER_HOST:-}" ]; then
    echo "cargo.sh: PB_CARGO_DIRECT=1 only in a GitHub Actions job (GITHUB_ACTIONS=true, CI=true, no DOCKER_HOST)" >&2
    exit 2
  fi
  for v in PB_DOCKER_NETWORK PB_DOCKER_ENV PB_RUST_IMAGE PB_TARGET_DIR PB_HOST_ROOT \
           PB_CACHE_ROOT PB_SIGNING_BOX PB_NET_PREFIX PB_NAME_PREFIX; do
    if [ -n "${!v:-}" ]; then echo "cargo.sh: $v is a docker-mode option, not allowed with PB_CARGO_DIRECT=1" >&2; exit 2; fi
  done
  exec cargo "$@"
elif [ -n "${PB_CARGO_DIRECT:-}" ]; then
  echo "cargo.sh: PB_CARGO_DIRECT must be 1 or unset" >&2; exit 2
fi
# Every container is labelled pb.session (environment rule): PB_SESSION, else "cargo". Checked before anything else
# in docker mode, so a bad name never reaches docker.
SESSION_LABEL="${PB_SESSION:-cargo}"
[[ "$SESSION_LABEL" =~ ^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$ ]] || { echo "cargo.sh: PB_SESSION must match ^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$" >&2; exit 2; }
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WS="$(cd "${PB_WORKSPACE:-$REPO/..}" && pwd)"
# Host path of PB_WORKSPACE: PB_HOST_ROOT, else read from this container's own mounts, else the same path (no container).
HOST_ROOT="${PB_HOST_ROOT:-$(docker inspect "$(hostname)" --format "{{range .Mounts}}{{if eq .Destination \"$WS\"}}{{.Source}}{{end}}{{end}}" 2>/dev/null || true)}"
HOST_ROOT="${HOST_ROOT:-$WS}"
to_host() { case "$1" in "$WS"/*) echo "$HOST_ROOT${1#"$WS"}";; *) echo "$1";; esac; }
IMAGE="${PB_RUST_IMAGE:-rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55}"
# One target dir per checkout (key = its path under PB_WORKSPACE). A shared target dir is unsafe: workspace
# crates hash the same in every worktree, so cargo reused other worktrees' builds by mtime (stale
# pb-formats; contracts-v0 test binaries run on v0.2 sources) and concurrent builds clobbered rlibs.
KEY="$(echo "${REPO#"$WS"/}" | tr '/' '_')"
# Host-specific locations are settings (defaults under PB_WORKSPACE, the repository's parent by default):
#   PB_CACHE_ROOT   target dirs, cargo home and ci-tools (default PB_WORKSPACE/pb-target)
#   PB_SIGNING_BOX  local signing-box checkout, mounted read-only for pb-formats (default PB_WORKSPACE/signing-box)
#   PB_NET_PREFIX   required prefix of PB_DOCKER_NETWORK (default pb)
#   PB_NAME_PREFIX  if set, the container is named <prefix>-cargo-<pid> (default: unnamed)
CACHE="${PB_CACHE_ROOT:-$WS/pb-target}"
SIGNING_BOX="${PB_SIGNING_BOX:-$WS/signing-box}"
NET_PREFIX="${PB_NET_PREFIX:-pb}"
for v in "$CACHE" "$SIGNING_BOX"; do
  case "$v" in "$WS"/*) ;; *) echo "cargo.sh: PB_CACHE_ROOT and PB_SIGNING_BOX must be under $WS (PB_WORKSPACE)" >&2; exit 2;; esac
  [[ "$v" != *..* ]] || { echo "cargo.sh: PB_CACHE_ROOT and PB_SIGNING_BOX may not contain .." >&2; exit 2; }
done
[ -d "$SIGNING_BOX" ] || { echo "cargo.sh: PB_SIGNING_BOX is not a directory: $SIGNING_BOX" >&2; exit 2; }
[[ "$NET_PREFIX" =~ ^[a-z][a-z0-9]{0,15}$ ]] || { echo "cargo.sh: PB_NET_PREFIX must match ^[a-z][a-z0-9]{0,15}$" >&2; exit 2; }
NAME=()
if [ -n "${PB_NAME_PREFIX:-}" ]; then
  [[ "$PB_NAME_PREFIX" =~ ^[a-z][a-z0-9-]{0,30}$ ]] || { echo "cargo.sh: PB_NAME_PREFIX must match ^[a-z][a-z0-9-]{0,30}$" >&2; exit 2; }
  NAME=(--name "$PB_NAME_PREFIX-cargo-$$")
fi
TARGET="${PB_TARGET_DIR:-$CACHE/verify/$KEY}"
mkdir -p "$TARGET" "$CACHE/cargo-home" "$CACHE/ci-tools/bin"
# Optional, for tests against the shared local stack (deliberately not a free-form docker passthrough):
#   PB_DOCKER_NETWORK  a $PB_NET_PREFIX-* Docker network to join, e.g. pb-local
#   PB_DOCKER_ENV      space-separated variable NAMES passed through with their current values (-e NAME),
#                      so values (e.g. per-session credentials) never appear on the command line
EXTRA=()
if [ -n "${PB_DOCKER_NETWORK:-}" ]; then
  [[ "$PB_DOCKER_NETWORK" =~ ^${NET_PREFIX}-[a-z0-9-]+$ ]] || { echo "cargo.sh: PB_DOCKER_NETWORK must be a $NET_PREFIX-* network" >&2; exit 2; }
  EXTRA+=(--network "$PB_DOCKER_NETWORK")
fi
for name in ${PB_DOCKER_ENV:-}; do
  [[ "$name" =~ ^[A-Z_][A-Z0-9_]*$ ]] || { echo "cargo.sh: PB_DOCKER_ENV takes variable names only: $name" >&2; exit 2; }
  EXTRA+=(-e "$name")
done
exec docker run --rm ${NAME[@]+"${NAME[@]}"} --label "pb.session=$SESSION_LABEL" --user "$(id -u):$(id -g)" ${EXTRA[@]+"${EXTRA[@]}"} \
  -v "$(to_host "$REPO")":/src -v "$(to_host "$TARGET")":/target -v "$(to_host "$CACHE/cargo-home")":/cargo-home \
  -v "$(to_host "$SIGNING_BOX")":/deps/signing-box:ro \
  -v "$(to_host "$CACHE/ci-tools/bin")":/opt/ci-tools/bin:ro -e PATH=/opt/ci-tools/bin:/cargo-home/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  -e CARGO_TARGET_DIR=/target -e CARGO_HOME=/cargo-home -e HOME=/tmp \
  -e CARGO_INCREMENTAL=0 -e CARGO_PROFILE_DEV_DEBUG=line-tables-only -e CARGO_PROFILE_TEST_DEBUG=line-tables-only \
  -e CARGO_NET_GIT_FETCH_WITH_CLI=true -e GIT_CONFIG_COUNT=1 \
  -e GIT_CONFIG_KEY_0=url.file:///deps/signing-box.insteadOf -e GIT_CONFIG_VALUE_0=https://github.com/OmnivoreLab/signing-box \
  -w /src "$IMAGE" cargo "$@"
