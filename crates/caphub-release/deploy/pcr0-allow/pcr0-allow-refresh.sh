#!/bin/sh
# refresh pb-ledger's PCR0 allow-list from the verified release log.
#
# Runs UNPRIVILEGED (user caphub-pcr0) from caphub-pcr0-allow.timer. `caphub verify release
# --pcr0-allow-out` (cli-verify) verifies the whole log against the trust root from the
# signing-box release tag and writes the list atomically; if verification fails it leaves the old
# file in place. Signalling pb-ledger is a separate root unit (caphub-pcr0-allow-signal), which
# compares the file with what it last signalled, so a failed signal is retried.
#
# Exit codes (caphub verify): 0 verified; 5 verified with only no-op junk alarms (treated as 0,
# by design); 3 verified and written, but the log has real alarms, or the list would have gone back
# in log seq (the old file is kept). Otherwise the new list is valid and applied; either way
# the unit fails so someone looks; anything else = not verified, file untouched.
#
# Configuration (EnvironmentFile, see pcr0-allow.env.example):
#   CAPHUB, RELEASELOG_MIRROR, RELEASELOG_SYNC (optional command), TRUST_ROOT_FILE, BOX_CONFIG_FILE,
#   ALLOW_FILE. BOX_CONFIG_FILE is the activated box release's committed box config:
#   caphub binds it to that release's signed box_config_sha256 and writes its attestation
#   root into the list (pb-ledger requires it). A config that is not the activated release's is
#   refused and the old list stays (fail closed) until the host gets the new release's config.
set -eu
set -f  # RELEASELOG_SYNC is split into words, never globbed

: "${CAPHUB:?}" "${RELEASELOG_MIRROR:?}" "${TRUST_ROOT_FILE:?}" "${BOX_CONFIG_FILE:?}" "${ALLOW_FILE:?}"

if [ -n "${RELEASELOG_SYNC:-}" ]; then
    # shellcheck disable=SC2086
    $RELEASELOG_SYNC
fi

root=$(tr -d '\n' < "$TRUST_ROOT_FILE")
case "$root" in
    *[!0-9a-f]*|'') echo "trust root file is not 64 lowercase hex" >&2; exit 2 ;;
esac
[ "${#root}" -eq 64 ] || { echo "trust root file is not 64 lowercase hex" >&2; exit 2; }

status=0
"$CAPHUB" verify release --mirror "$RELEASELOG_MIRROR" --trust-root "$root" \
    --pcr0-allow-out "$ALLOW_FILE" --box-config "$BOX_CONFIG_FILE" || status=$?
case "$status" in
    0) ;;
    # chain valid, only no-op junk alarms (objects any uploader could write): the list is
    # valid and written, like 0; the junk is reported by caphub itself.
    5) status=0 ;;
    3) echo "ALARM: the release log has alarms (see above); the PCR0 allow-list was still written, unless caphub reported that the list would go back in log seq (then the old list is kept)" >&2 ;;
    *) echo "ALARM: release log not verified (exit $status); PCR0 allow-list left as it was" >&2 ;;
esac
exit "$status"
