#!/usr/bin/env bash
# latency.sh — inject one-way latency on OUTBOUND (and optionally INBOUND)
# RadSec traffic, to/from ANY peer.
# Runnable from anywhere as `latency` (symlinked onto PATH by setup.sh).
# `set`/`clear` self-elevate with sudo (they call `tc`); no need to type sudo.
#
# Portable: it matches RadSec by PORT, not by a hardcoded peer IP, so it works
# unchanged on either end of a RadSec link and to any destination:
#   - a RadSec server's outbound replies have   source port = RadSec (2083)
#   - a RadSec client's outbound requests have   dest   port = RadSec (2083)
# Both are matched, so the same script delays the outbound leg on whichever
# node you run it. Run it on BOTH ends of a link to model a distant server with
# a ~2N round-trip delay (N each way); run it on one end for ~N per round trip.
#
# Usage (no peer IP needed; set/clear self-elevate with sudo):
#   latency set 200        # add 200 ms one-way to outbound RadSec
#   latency set 200 5      # 200 ms delay with 5 ms jitter
#   latency set-inbound 50 # add 50 ms one-way to inbound RadSec (via IFB)
#   latency clear          # remove outbound + inbound qdiscs, back to LAN speed
#   latency show           # print outbound/inbound delay (no sudo needed)
#
# Inbound: tc can only shape egress, so inbound RadSec is redirected from the
# interface's ingress qdisc to an IFB device, and netem delays it on the IFB's
# egress. Useful when the peer (e.g. a real AP) can't run `latency` itself.
#
# Add -v / --verbose to any subcommand to also print the raw tc/netem output.
# With -v, `show` includes the netem packet counter — it MUST climb during an
# auth; if it stays ~0 the egress interface is wrong (override IFACE) or RadSec
# isn't on the expected PORT.
#
# Env overrides (otherwise auto/sane defaults):
#   IFACE — egress interface (default: the default-route interface)
#   PORT  — RadSec port (default 2083)
#   IFB   — IFB device used for inbound delay (default ifb0)

set -euo pipefail

# -v / --verbose may appear anywhere in the args. Without it the script prints
# clean one-line summaries; with it, the raw tc/netem output too. Default from
# the environment so the flag survives the sudo re-exec below.
VERBOSE="${VERBOSE:-0}"
args=()
for a in "$@"; do
    case "$a" in
        -v|--verbose) VERBOSE=1 ;;
        *) args+=("$a") ;;
    esac
done
set -- ${args[@]+"${args[@]}"}   # safe empty-array expansion under set -u
export VERBOSE

# Self-elevate for the mutating actions. `set` and `clear` call `tc`, which needs
# root; `show` is read-only and runs as-is (so a quick inspect never prompts for a
# password). If we aren't root, re-exec the whole script under sudo. Running
# `sudo latency …` directly still works — the guard sees EUID 0 and skips. sudo
# resets the environment, so IFACE/PORT/IFB/VERBOSE are preserved explicitly.
case "${1:-show}" in
    set|set-inbound|clear|off|none|reset)
        if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
            exec sudo --preserve-env=IFACE,PORT,IFB,VERBOSE "$0" "$@"
        fi
        ;;
esac

# Default to the interface of the default route — that's where outbound traffic
# to any off-link destination leaves, so it needs no per-host configuration.
IFACE="${IFACE:-$(ip -o route show default 2>/dev/null \
    | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')}"
PORT="${PORT:-2083}"
IFB="${IFB:-ifb0}"

if [[ -z "${IFACE}" ]]; then
    echo "error: could not determine egress interface; set IFACE=<iface>" >&2
    exit 1
fi

# Extract the netem delay (and jitter) configured on a device, or "" if none.
# `|| true`: no netem set => grep matches nothing => non-zero, which would
# trip set -e/pipefail; an empty result is the "no latency" case, not an error.
_netem_delay() {
    tc qdisc show dev "$1" 2>/dev/null \
        | grep -oE 'delay [0-9.]+[a-z]+( [0-9.]+[a-z]+)?' | head -1 \
        | sed 's/^delay //' || true
}

# Print the active RadSec latency per direction. With -v, also dump the raw tc
# qdisc/filter state (incl. the delayed-packet counters).
_show() {
    local out in=""
    out="$(_netem_delay "$IFACE")"
    if tc qdisc show dev "$IFACE" ingress 2>/dev/null | grep -q ingress; then
        in="$(_netem_delay "$IFB")"
    fi
    echo "${IFACE} outbound: ${out:-no RadSec latency set}"
    echo "${IFACE} inbound:  ${in:-no RadSec latency set}"
    if [[ "$VERBOSE" == "1" ]]; then
        echo
        echo "=== qdisc on ${IFACE} ==="
        tc -s qdisc show dev "$IFACE"
        echo
        echo "=== filters on ${IFACE} ==="
        tc filter show dev "$IFACE"
        echo
        echo "=== ingress filters on ${IFACE} ==="
        tc filter show dev "$IFACE" parent ffff: 2>/dev/null || true
        if ip link show "$IFB" >/dev/null 2>&1; then
            echo
            echo "=== qdisc on ${IFB} ==="
            tc -s qdisc show dev "$IFB"
        fi
    fi
}

_netem_args() {
    local delay_ms="$1"
    local jitter_ms="${2:-}"
    netem_args=("delay" "${delay_ms}ms")
    if [[ -n "${jitter_ms}" ]]; then
        netem_args+=("${jitter_ms}ms" "distribution" "normal")
    fi
}

_set() {
    local delay_ms="$1"
    local jitter_ms="${2:-}"
    local netem_args
    _netem_args "$delay_ms" "$jitter_ms"

    # Idempotent: tear down any existing qdisc tree before adding the new one.
    # Suppress errors from `del` when there's nothing there to delete.
    tc qdisc del dev "$IFACE" root 2>/dev/null || true

    # Three-class prio qdisc. Class 1:3 carries the delayed traffic; the other
    # classes pass through at native speed. The two filters below route ALL
    # outbound RadSec (RadSec as either source or dest port, any peer IP) into
    # 1:3 — no destination address is matched, which is what makes this portable.
    tc qdisc add dev "$IFACE" root handle 1: prio
    tc qdisc add dev "$IFACE" parent 1:3 handle 30: netem "${netem_args[@]}"
    tc filter add dev "$IFACE" parent 1:0 protocol ip u32 \
        match ip sport "$PORT" 0xffff \
        flowid 1:3
    tc filter add dev "$IFACE" parent 1:0 protocol ip u32 \
        match ip dport "$PORT" 0xffff \
        flowid 1:3

    echo "${IFACE}: ${delay_ms}ms${jitter_ms:+ ±${jitter_ms}ms jitter} on outbound RadSec (port ${PORT})"
    if [[ "$VERBOSE" == "1" ]]; then
        echo
        tc -s qdisc show dev "$IFACE"
    fi
}

_set_inbound() {
    local delay_ms="$1"
    local jitter_ms="${2:-}"
    local netem_args
    _netem_args "$delay_ms" "$jitter_ms"

    modprobe ifb numifbs=0
    ip link show "$IFB" >/dev/null 2>&1 || ip link add "$IFB" type ifb
    ip link set dev "$IFB" up

    # Idempotent: tear down any existing ingress/IFB state first.
    tc qdisc del dev "$IFACE" ingress 2>/dev/null || true
    tc qdisc del dev "$IFB" root 2>/dev/null || true

    # Redirect inbound RadSec (either direction of the TCP connection) to the
    # IFB, whose egress netem qdisc applies the delay before local delivery.
    tc qdisc add dev "$IFACE" handle ffff: ingress
    tc filter add dev "$IFACE" parent ffff: protocol ip u32 \
        match ip sport "$PORT" 0xffff \
        action mirred egress redirect dev "$IFB"
    tc filter add dev "$IFACE" parent ffff: protocol ip u32 \
        match ip dport "$PORT" 0xffff \
        action mirred egress redirect dev "$IFB"
    tc qdisc add dev "$IFB" root netem "${netem_args[@]}"

    echo "${IFACE}: ${delay_ms}ms${jitter_ms:+ ±${jitter_ms}ms jitter} on inbound RadSec (port ${PORT}, via ${IFB})"
    if [[ "$VERBOSE" == "1" ]]; then
        echo
        tc -s qdisc show dev "$IFB"
    fi
}

_clear() {
    tc qdisc del dev "$IFACE" root 2>/dev/null || true
    tc qdisc del dev "$IFACE" ingress 2>/dev/null || true
    if ip link show "$IFB" >/dev/null 2>&1; then
        tc qdisc del dev "$IFB" root 2>/dev/null || true
    fi
    echo "${IFACE}: outbound + inbound latency cleared"
}

case "${1:-show}" in
    set)
        if [[ $# -lt 2 ]]; then
            echo "usage: $0 set <delay_ms> [jitter_ms] [-v]" >&2
            exit 1
        fi
        _set "$2" "${3:-}"
        ;;
    set-inbound)
        if [[ $# -lt 2 ]]; then
            echo "usage: $0 set-inbound <delay_ms> [jitter_ms] [-v]" >&2
            exit 1
        fi
        _set_inbound "$2" "${3:-}"
        ;;
    clear|off|none|reset)
        _clear
        ;;
    show|status|"")
        _show
        ;;
    *)
        cat >&2 <<EOF
usage: $0 {set <delay_ms> [jitter_ms] | set-inbound <delay_ms> [jitter_ms] | clear | show} [-v]

set:          delays all outbound RadSec (port ${PORT}, any peer) on the egress interface.
set-inbound:  delays all inbound RadSec on that interface (redirected via ${IFB}).
clear:        removes both.
  -v / --verbose   also print the raw tc/netem output
Env vars (current values):
  IFACE = ${IFACE}
  PORT  = ${PORT}
  IFB   = ${IFB}
EOF
        exit 1
        ;;
esac
