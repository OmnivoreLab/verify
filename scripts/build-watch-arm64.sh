#!/usr/bin/env bash
# Build the caphub Lambda artifact (static aarch64-unknown-linux-musl, --release, --locked) from a
# CLEAN checkout of one commit, in the project-owned image ci/musl-arm64/Dockerfile (same pinned
# rustc 1.94.1 as the gate). Writes <out>/caphub (the binary), <out>/caphub.sha256 and
# <out>/README.txt (commit, Dockerfile hash, image digests, rustc, trusted inputs, sha256).
# Offline. Dependencies are NOT taken from the shared cargo home's extracted sources: only its
# downloaded .crate archives, registry index and git databases are copied into a fresh cargo home,
# so cargo re-extracts every crate (checking each .crate against Cargo.lock's checksum) and checks
# out every git dependency at its locked commit. Run `scripts/cargo.sh fetch --locked` first if a
# dependency is missing.
# Usage: scripts/build-watch-arm64.sh <commit> <out dir under PB_WORKSPACE>
# PB_WORKSPACE: the folder the host Docker daemon can mount (default: this repository's parent).
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
WS="$(cd "${PB_WORKSPACE:-$REPO/..}" && pwd)"
# Resolve the commit once, as a full SHA: the README names exactly what was built.
SHA="$(git -C "$REPO" rev-parse --verify --end-of-options "${1:?commit}^{commit}")"
OUT_ARG="${2:?out dir}"
mkdir -p "$OUT_ARG"
OUT="$(cd "$OUT_ARG" && pwd -P)"
case "$OUT" in
  "$WS"/*) ;;
  *) echo "the out dir must be under $WS (PB_WORKSPACE; it is mounted into the build container)" >&2; exit 2 ;;
esac
# PB_WATCH_ARCH: arm64 (default; the Lambda artifact that is released) or x86_64 (a dev-only build of the
# same commit, Cargo.lock and toolchain for hosts without arm64 emulation; never promoted).
case "${PB_WATCH_ARCH:-arm64}" in
  arm64)  ARCH=arm64;  TRIPLE=aarch64-unknown-linux-musl; KIND="Lambda artifact"; CC_NAME="aarch64 musl" ;;
  x86_64) ARCH=x86_64; TRIPLE=x86_64-unknown-linux-musl;  KIND="DEV-ONLY build, never promoted"; CC_NAME="x86_64 musl" ;;
  *) echo "PB_WATCH_ARCH must be arm64 or x86_64" >&2; exit 2 ;;
esac
FEATURES=""
DOCKERFILE="$REPO/ci/musl-$ARCH/Dockerfile"
DOCKERFILE_SHA="$(sha256sum < "$DOCKERFILE" | cut -d' ' -f1)"
# Settings: PB_IMAGE_PREFIX names the local build image
# (<prefix>-musl-<arch>; the tag is not part of the artifact, only the image ID is recorded),
# PB_CACHE_ROOT holds the shared cargo home and temp dirs (must be under PB_WORKSPACE).
IMAGE_PREFIX="${PB_IMAGE_PREFIX:-pb}"
[[ "$IMAGE_PREFIX" =~ ^[a-z][a-z0-9]{0,15}$ ]] || { echo "PB_IMAGE_PREFIX must match ^[a-z][a-z0-9]{0,15}$" >&2; exit 2; }
CACHE="${PB_CACHE_ROOT:-$WS/pb-target}"
case "$CACHE" in "$WS"/*) ;; *) echo "PB_CACHE_ROOT must be under $WS (PB_WORKSPACE)" >&2; exit 2 ;; esac
[[ "$CACHE" != *..* ]] || { echo "PB_CACHE_ROOT may not contain .." >&2; exit 2; }
TAG="$IMAGE_PREFIX-musl-$ARCH:1.94.1-${DOCKERFILE_SHA:0:16}"
# CARGO_BUILD_JOBS (optional, 1-64) caps parallel compile jobs on a shared host. The binary must not depend
# on it; its sha256 in README.txt is what a rebuild is compared by.
JOBS=()
if [ -n "${CARGO_BUILD_JOBS:-}" ]; then
  [[ "$CARGO_BUILD_JOBS" =~ ^([1-9]|[1-5][0-9]|6[0-4])$ ]] || { echo "CARGO_BUILD_JOBS must be 1-64" >&2; exit 2; }
  JOBS=(-e CARGO_BUILD_JOBS)
fi
# PB_NAME_PREFIX (optional): the compile container is named <prefix>-<unix time> (default: unnamed).
NAME=()
if [ -n "${PB_NAME_PREFIX:-}" ]; then
  [[ "$PB_NAME_PREFIX" =~ ^[a-z][a-z0-9-]{0,40}$ ]] || { echo "PB_NAME_PREFIX must match ^[a-z][a-z0-9-]{0,40}$" >&2; exit 2; }
  NAME=(--name "$PB_NAME_PREFIX-$(date +%s)")
fi
# PB_BUILDER: the BuildKit builder (default: the daemon's own). Another builder (docker-container driver) exports
# with type=docker so the image lands in the daemon. The artifact's fingerprint is the binary's sha256, not the image ID.
BUILDER="${PB_BUILDER:-default}"
[[ "$BUILDER" =~ ^[a-z][a-z0-9-]{0,40}$ ]] || { echo "PB_BUILDER must match ^[a-z][a-z0-9-]{0,40}$" >&2; exit 2; }
EXPORT=image; [ "$BUILDER" = default ] || EXPORT=docker
docker buildx build --builder "$BUILDER" -q --provenance=false --sbom=false \
  --build-arg SOURCE_DATE_EPOCH=0 --label pb.purpose=musl-$ARCH \
  --output "type=$EXPORT,name=$TAG,rewrite-timestamp=true" - < "$DOCKERFILE" >/dev/null
IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$TAG")"

# Under $CACHE: paths the host Docker daemon can mount (this may run in a container).
mkdir -p "$CACHE/tmp"
WORK="$(mktemp -d "$CACHE"/tmp/caphub-artifact.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/src" "$WORK/cargo-home/registry" "$WORK/cargo-home/git"
git -C "$REPO" archive --format=tar "$SHA" | tar -x -C "$WORK/src"
SHARED="$CACHE/cargo-home"
for d in registry/index registry/cache git/db; do
  if [ -d "$SHARED/$d" ]; then
    mkdir -p "$WORK/cargo-home/$(dirname "$d")"
    cp -a "$SHARED/$d" "$WORK/cargo-home/$d"
  fi
done
to_host() {
  local root
  root="$(docker inspect "$(hostname)" --format "{{range .Mounts}}{{if eq .Destination \"$WS\"}}{{.Source}}{{end}}{{end}}" 2>/dev/null || true)"
  if [ -n "$root" ]; then echo "$root${1#"$WS"}"; else echo "$1"; fi
}
docker run --rm ${NAME[@]+"${NAME[@]}"} --network none ${JOBS[@]+"${JOBS[@]}"} --user "$(id -u):$(id -g)" \
  --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:exec \
  -e HOME=/tmp -e CARGO_HOME=/cargo-home -e CARGO_NET_OFFLINE=true \
  -e CARGO_TARGET_DIR=/tmp/target -e SOURCE_DATE_EPOCH=0 \
  -v "$(to_host "$WORK/src")":/src:ro -v "$(to_host "$WORK/cargo-home")":/cargo-home \
  -v "$(to_host "$OUT")":/out -w /src "$IMAGE_ID" sh -euc '
    cargo build --release --locked -p caphub --target '"$TRIPLE"' '"$FEATURES"'
    cp /tmp/target/'"$TRIPLE"'/release/caphub /out/caphub
    rustc --version > /out/rustc.txt'
( cd "$OUT" && sha256sum caphub > caphub.sha256 )
# a release-feature binary carries no stand-in material (fails the build).
if [ -z "$FEATURES" ]; then "$REPO/scripts/check-release-binary.sh" "$OUT/caphub"; fi
cat > "$OUT/README.txt" <<TXT
caphub ($KIND, $TRIPLE, static, --release --locked${FEATURES:+ $FEATURES})
source commit:  $SHA
build image:    $IMAGE_ID
  Dockerfile:   ci/musl-$ARCH/Dockerfile sha256 $DOCKERFILE_SHA
  base:         rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55
rustc:          $(cat "$OUT/rustc.txt")
trusted inputs: the $CC_NAME C cross toolchain (gcc 12.4, binutils, musl libc; it compiles
                aws-lc and links the binary) is /usr/local/musl from the community image
                $(sed -n 's/^FROM \(messense[^ ]*\) AS cc$/\1/p' "$DOCKERFILE"),
                pinned by digest but built by a third party.
dependencies:   re-extracted from the .crate archives (Cargo.lock checksums) and git databases at
                their locked commits, in a fresh cargo home; no pre-extracted source was used.
sha256:         $(cut -d' ' -f1 "$OUT/caphub.sha256")
TXT
rm -f "$OUT/rustc.txt"
cat "$OUT/README.txt"
