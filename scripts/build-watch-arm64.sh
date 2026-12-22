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
DOCKERFILE="$REPO/ci/musl-arm64/Dockerfile"
DOCKERFILE_SHA="$(sha256sum < "$DOCKERFILE" | cut -d' ' -f1)"
TAG="pb-musl-arm64:1.94.1-${DOCKERFILE_SHA:0:16}"
docker buildx build --builder default -q --provenance=false --sbom=false \
  --build-arg SOURCE_DATE_EPOCH=0 --label pb.purpose=musl-arm64 \
  --output "type=image,name=$TAG,rewrite-timestamp=true" - < "$DOCKERFILE" >/dev/null
IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$TAG")"

# Under PB_WORKSPACE/pb-target: paths the host Docker daemon can mount (this may run in a container).
mkdir -p "$WS/pb-target/tmp"
WORK="$(mktemp -d "$WS/pb-target/tmp/caphub-artifact.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/src" "$WORK/cargo-home/registry" "$WORK/cargo-home/git"
git -C "$REPO" archive --format=tar "$SHA" | tar -x -C "$WORK/src"
SHARED="$WS/pb-target/cargo-home"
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
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:exec \
  -e HOME=/tmp -e CARGO_HOME=/cargo-home -e CARGO_NET_OFFLINE=true \
  -e CARGO_TARGET_DIR=/tmp/target -e SOURCE_DATE_EPOCH=0 \
  -v "$(to_host "$WORK/src")":/src:ro -v "$(to_host "$WORK/cargo-home")":/cargo-home \
  -v "$(to_host "$OUT")":/out -w /src "$IMAGE_ID" sh -euc '
    cargo build --release --locked -p caphub --target aarch64-unknown-linux-musl
    cp /tmp/target/aarch64-unknown-linux-musl/release/caphub /out/caphub
    rustc --version > /out/rustc.txt'
( cd "$OUT" && sha256sum caphub > caphub.sha256 )
cat > "$OUT/README.txt" <<TXT
caphub (Lambda artifact, aarch64-unknown-linux-musl, static, --release --locked)
source commit:  $SHA
build image:    $IMAGE_ID
  Dockerfile:   ci/musl-arm64/Dockerfile sha256 $DOCKERFILE_SHA
  base:         rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55
rustc:          $(cat "$OUT/rustc.txt")
trusted inputs: the aarch64 musl C cross toolchain (gcc 12.4, binutils, musl libc; it compiles
                aws-lc and links the binary) is /usr/local/musl from the community image
                messense/rust-musl-cross@sha256:02e790506c5f15a533bc05b3af8719b16a8a2314480f6f0fdc0166432035d9b4,
                pinned by digest but built by a third party.
dependencies:   re-extracted from the .crate archives (Cargo.lock checksums) and git databases at
                their locked commits, in a fresh cargo home; no pre-extracted source was used.
sha256:         $(cut -d' ' -f1 "$OUT/caphub.sha256")
TXT
rm -f "$OUT/rustc.txt"
cat "$OUT/README.txt"
