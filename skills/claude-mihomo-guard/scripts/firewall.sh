#!/bin/sh
# Run only the installed, reviewed root-owned copy. Never load the main ruleset.
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
base=/Library/PrivilegedHelperTools/local.claude.mihomo.guard
anchor=com.apple/000.local.claude.guard
token=/var/run/local.claude.mihomo.guard.token
receipt=/var/run/local.claude.mihomo.guard.verified
report() {
    /usr/bin/openssl dgst -sha256 "$base/rules.pf" | awk '{print $NF}' > "$receipt.next"
    chmod 644 "$receipt.next"
    mv "$receipt.next" "$receipt"
}
pf() { /sbin/pfctl -a "$anchor" "$@"; }
enabled() { /sbin/pfctl -s info | grep -q 'Status: Enabled'; }
attached() { /sbin/pfctl -sr | grep -Fq 'anchor "com.apple/*"'; }
verify() {
    enabled && attached && [ -s "$token" ] || return 1
    read -r blocks passes < "$base/counts" || return 1
    live=$(pf -sr) || return 1
    [ "$(printf '%s\n' "$live" | grep -c '^block .*out quick')" = "$blocks" ] &&
    [ "$(printf '%s\n' "$live" | grep -c '^pass out quick')" = "$passes" ] &&
    pf -s Tables | grep -qw cmg_web &&
    pf -s Tables | grep -qw cmg_lan
}
acquire() {
    if [ ! -s "$token" ] || ! enabled; then
        state=$(/sbin/pfctl -E 2>&1)
        ref=$(printf '%s\n' "$state" | awk '/Token/ {print $NF; exit}')
        case "$ref" in ''|*[!0-9]*) exit 1;; esac
        printf '%s\n' "$ref" > "$token"
    fi
    enabled
}
[ "$(id -u)" = 0 ] || exit 1
# Serialize periodic checks and manual switches.
lock=/var/run/local.claude.mihomo.guard.lock
mkdir "$lock" || exit 1
trap 'rmdir "$lock"' EXIT
case "${1:-status}" in
    status) [ ! -f "$base/disabled" ] && verify || exit 1; echo "PF guard present" ;;
    pilot)
        attached
        current=$(pf -sr)
        [ -z "$current" ] && [ ! -e "$token" ] || exit 1
        printf '%s\n' 'block drop out quick inet proto tcp from any to 192.0.2.67 port 443' | pf -f -
        acquire
        pf -sr | grep -Fq '192.0.2.67' ;;
    on|maintain)
        if [ "$1" = maintain ]; then
            [ ! -f "$base/disabled" ] || exit 0
            if verify; then report; exit 0; fi
        fi
        attached || exit 1
        pf -nf "$base/rules.pf"
        pf -f "$base/rules.pf"
        acquire
        verify || exit 1
        if [ -f "$base/disabled" ]; then unlink "$base/disabled"; fi
        report ;;
    off)
        if [ -f "$receipt" ]; then unlink "$receipt"; fi
        touch "$base/disabled"
        pf -F rules
        pf -F Tables
        if [ -s "$token" ]; then
            /sbin/pfctl -X "$(cat "$token")"
            unlink "$token"
        fi ;;
    *) exit 2 ;;
esac
