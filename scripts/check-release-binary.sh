#!/usr/bin/env bash
# no stand-in material in a shipped caphub binary. The attestation root
# comes only from the signed box config; nothing in a release build may read a stand-in root, take
# a local/stand-in flag or print stand-in wording. Fails (exit 1) when the binary contains any of
# the markers below; exit 2 when it cannot be read. Run on every release-feature build
# (scripts/build-watch-arm64.sh) and in CI on the built binary.
# Not markers: pb-releaselog's REFUSAL of a top-level "standin" config key and of "standin" cargo
# features (release's shared rule must name what it refuses); those are listed so the scan
# reports them, never fails on them.
set -euo pipefail
BIN="${1:?usage: check-release-binary.sh <caphub binary>}"
[ -f "$BIN" ] && [ -r "$BIN" ] || { echo "FAIL: $BIN is not a readable file" >&2; exit 2; }
MARKERS=(
  'PB_STANDIN_ROOT'
  'local_standin'
  'local-standin'
  'standin-root-file'
  'standin_root'
  'pin_from_capdev_standin'
  'STAND-IN'
  'stand-in root'
  'LOCAL STAND-IN'
  'capdev-verify-standin'
)
rc=0
for m in "${MARKERS[@]}"; do
  if LC_ALL=C grep -aqF -- "$m" "$BIN"; then
    echo "FAIL: $BIN contains stand-in material: \"$m\"" >&2
    rc=1
  fi
done
# Report (never fail on) the refusal literals of the shared release rule.
n="$(LC_ALL=C grep -aoi 'standin' "$BIN" | wc -l)"
echo "info: $n occurrence(s) of the word in refusal rules (pb-releaselog box_config_refusal / feature refusal)"
[ "$rc" = 0 ] && echo "OK: no stand-in material in $BIN"
exit "$rc"
