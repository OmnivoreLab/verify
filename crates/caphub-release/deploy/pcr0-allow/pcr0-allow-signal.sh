#!/bin/sh
# FORMATS §31.3: tell pb-ledger to re-read its PCR0 allow-list when the list changed.
#
# Runs as root (only root may signal pb-ledger), from caphub-pcr0-allow-signal.path (on change)
# and .timer (retry). It never parses the list: it hashes it and compares with the hash it last
# signalled successfully, so a failed signal is retried at the next run.
#   ALLOW_FILE   the list (written by the unprivileged refresh unit)
#   LEDGER_UNIT  pb-ledger's systemd unit
#   STATE        where the last signalled hash is kept (root-only)
set -eu
: "${ALLOW_FILE:?}" "${LEDGER_UNIT:?}" "${STATE:?}"

# Only a regular file, never through a link.
if [ -L "$ALLOW_FILE" ] || [ ! -f "$ALLOW_FILE" ]; then
    echo "ALARM: $ALLOW_FILE is missing or not a regular file" >&2
    exit 2
fi
now=$(sha256sum < "$ALLOW_FILE" | cut -d' ' -f1)
last=""
[ -f "$STATE" ] && last=$(cat "$STATE")
[ "$now" = "$last" ] && exit 0

echo "PCR0 allow-list changed (${last:-none} -> $now); signalling $LEDGER_UNIT"
systemctl kill --kill-whom=main --signal=HUP "$LEDGER_UNIT"
printf '%s\n' "$now" > "$STATE.tmp"
mv "$STATE.tmp" "$STATE"
