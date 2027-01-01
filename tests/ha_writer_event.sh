#!/bin/sh
# FreeBSD regression for the actual CARP event handler with a private cache.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base=$work/decision.json
cache=$base.vlan2821-104
sed -e "s|^cache=.*|cache=$base|" \
    -e "s|/var/run/hasync_writer_epoch\\.|$work/epoch.|" \
    "$(dirname "$0")/../src/etc/rc.syshook.d/carp/05-hasync-writer" > "$work/event"
for ready in true false; do
    printf '{"fingerprint":"abc:vlan2821-104:0","ready":%s}' "$ready" >"$cache"
    for other in 101@vlan3804 104@vlan2822 10@vlan2821 104@vlan28210 invalid; do
        sh "$work/event" "$other" BACKUP
        test -f "$cache"
    done
    sh "$work/event" 104@vlan2821 MASTER
    test ! -f "$cache"
    epoch=$work/epoch.vlan2821-104
    test -s "$epoch"
    before=$(cat "$epoch")
    sh "$work/event" 104@vlan2821 BACKUP
    after=$(cat "$epoch")
    test "$before" != "$after"  # An identical config still needs a new epoch.
done
echo 'Scoped CARP event tests passed'
