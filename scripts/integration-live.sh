#!/usr/bin/env bash
# Live raw packet and multicast verification in isolated Linux network
# namespaces. This is an integration harness, not a mock: it creates a real veth
# link, starts real services (HTTP, UDP echo, mDNS and SSDP responders) and runs
# the scanner's own raw/UDP/multicast code paths against them.
#
# Requirements (checked up front; the first missing one is named):
#   Linux, root (CAP_NET_ADMIN + CAP_NET_RAW), iproute2 (ip), iptables,
#   python3, ping, libpcap and the shaded JAR from
#   `mvn -B -DskipTests package`.
#
# Exit codes:
#   0  every live check passed
#   77 BLOCKED (prerequisite missing, or the kernel/network cannot provide the
#      capability); the reason is printed and must be reported as BLOCKED
#   1  a live check failed
#
# This script is never part of the default Maven build. CI runs it in the
# manual, privileged job in .github/workflows/raw-live.yml. See
# docs/RAW_VERIFICATION.md.
set -u

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PROBE_NS=${PROBE_NS:-nps-live-probe}
TARGET_NS=${TARGET_NS:-nps-live-target}
PROBE_IF=veth-probe
TARGET_IF=veth-target
PROBE_IP=10.211.55.1
TARGET_IP=10.211.55.2
# Every scan's stdout/stderr is kept under target/ so CI can upload it as
# evidence even when a check fails or a scan hangs.
WORK=$(pwd)/target/live-verification
rm -rf "$WORK"
mkdir -p "$WORK"
FAILURES=0
BLOCKERS=0
SUMMARY=()
PORT_REPORT=""

blocked() {
    printf 'BLOCKED: %s\n' "$*"
    exit 77
}
pass() {
    SUMMARY+=("PASS    $*")
    printf '[ PASS ] %s\n' "$*"
}
fail() {
    SUMMARY+=("FAIL    $*")
    FAILURES=$((FAILURES + 1))
    printf '[ FAIL ] %s\n' "$*"
}
block() {
    SUMMARY+=("BLOCKED $*")
    BLOCKERS=$((BLOCKERS + 1))
    printf '[BLOCKED] %s\n' "$*"
}
cleanup() {
    for ns in "$PROBE_NS" "$TARGET_NS"; do
        if ip netns list 2>/dev/null | grep -q "^$ns"; then
            for pid in $(ip netns pids "$ns" 2>/dev/null); do
                kill -9 "$pid" >/dev/null 2>&1 || true
            done
            ip netns del "$ns" >/dev/null 2>&1 || true
        fi
    done
}
trap cleanup EXIT INT TERM

# --- prerequisites --------------------------------------------------------
[ "$(uname -s)" = Linux ] || blocked \
    "live verification requires Linux network namespaces (this host is $(uname -s)); run it on Linux or use .github/workflows/raw-live.yml"
[ "$(id -u)" -eq 0 ] || blocked \
    "network namespaces and raw capture require root (CAP_NET_ADMIN and CAP_NET_RAW)"
for tool in ip iptables python3 ping; do
    command -v "$tool" >/dev/null 2>&1 || blocked "required tool is missing: $tool"
done

java_major() {
    "$1" -version 2>&1 | sed -nE 's/.*version "([0-9]+).*/\1/p' | head -1
}

# Root's default java may be older than the JDK used to build the JAR (the
# shaded classes need the project JDK). Find a Java 21+ runtime even when
# sudo did not preserve JAVA_HOME.
JAVA_BIN=""
for candidate in ${JAVA_HOME:+"$JAVA_HOME/bin/java"} "$(command -v java 2>/dev/null)" \
        /usr/lib/jvm/*/bin/java /opt/java/*/bin/java \
        /opt/hostedtoolcache/Java_Temurin-Hotspot_jdk/*/x64/bin/java \
        /opt/hostedtoolcache/Java_Temurin-Hotspot_jdk/*/arm64/bin/java; do
    [ -n "$candidate" ] || continue
    [ -x "$candidate" ] || continue
    major=$(java_major "$candidate")
    [ -n "$major" ] || continue
    if [ "$major" -ge 21 ]; then
        JAVA_BIN=$candidate
        break
    fi
done
[ -n "$JAVA_BIN" ] || blocked \
    "no Java 21+ runtime was found (set JAVA_HOME to the JDK used to build the JAR)"
echo "Java runtime: $JAVA_BIN ($($JAVA_BIN -version 2>&1 | head -1))"
if command -v ldconfig >/dev/null 2>&1 && ! ldconfig -p 2>/dev/null | grep -q 'libpcap'; then
    blocked "libpcap is missing (install libpcap0.8 or the distribution equivalent)"
fi
JAR=$(ls target/NPS-Network-Port-Scanner-*.jar 2>/dev/null | head -1)
[ -n "${JAR:-}" ] || blocked \
    "the shaded JAR is missing; build it first with: mvn -B -DskipTests package"

# --- isolated topology ----------------------------------------------------
ip netns add "$PROBE_NS" 2>/dev/null ||
    blocked "cannot create network namespaces (CONFIG_NET_NS missing or not permitted)"
if ! ip netns add "$TARGET_NS" 2>/dev/null; then
    ip netns del "$PROBE_NS" >/dev/null 2>&1
    blocked "cannot create network namespaces (CONFIG_NET_NS missing or not permitted)"
fi
if ! ip link add "$PROBE_IF" netns "$PROBE_NS" type veth peer name "$TARGET_IF" netns "$TARGET_NS"; then
    blocked "cannot create the veth pair (the kernel veth driver is unavailable)"
fi
ip netns exec "$PROBE_NS" ip addr add "$PROBE_IP/24" dev "$PROBE_IF" || blocked "cannot configure the probe interface"
ip netns exec "$TARGET_NS" ip addr add "$TARGET_IP/24" dev "$TARGET_IF" || blocked "cannot configure the target interface"
ip netns exec "$PROBE_NS" ip link set lo up
ip netns exec "$TARGET_NS" ip link set lo up
ip netns exec "$PROBE_NS" ip link set "$PROBE_IF" up
ip netns exec "$TARGET_NS" ip link set "$TARGET_IF" up
ip netns exec "$PROBE_NS" ip route add 224.0.0.0/4 dev "$PROBE_IF" 2>/dev/null || true
ip netns exec "$TARGET_NS" ip route add 224.0.0.0/4 dev "$TARGET_IF" 2>/dev/null || true

if ! ip netns exec "$PROBE_NS" ping -c 1 -W 2 "$TARGET_IP" >/dev/null 2>&1; then
    blocked "the veth link does not pass traffic between the namespaces"
fi

# --- controlled test targets ---------------------------------------------
# Port 8000: listening TCP service (open).
# Port 8001: no listener, the kernel answers RST (closed).
# Port 8002: iptables DROP, no reply (filtered).
# Port 9999: listening UDP echo (open). Port 9998: no listener (closed by ICMP).
ip netns exec "$TARGET_NS" python3 -m http.server 8000 --bind "$TARGET_IP" \
    >"$WORK/http.log" 2>&1 &
HTTP_PID=$!
ip netns exec "$TARGET_NS" python3 "$SCRIPT_DIR/live_responders.py" udp "$TARGET_IP" 9999 \
    >"$WORK/udp.log" 2>&1 &
UDP_PID=$!
ip netns exec "$TARGET_NS" python3 "$SCRIPT_DIR/live_responders.py" mdns "$TARGET_IP" \
    >"$WORK/mdns.log" 2>&1 &
MDNS_PID=$!
ip netns exec "$TARGET_NS" python3 "$SCRIPT_DIR/live_responders.py" ssdp "$TARGET_IP" \
    >"$WORK/ssdp.log" 2>&1 &
SSDP_PID=$!
ip netns exec "$TARGET_NS" iptables -A INPUT -p tcp --dport 8002 -j DROP ||
    blocked "iptables cannot install the filtered-port rule (CAP_NET_ADMIN missing in the target namespace)"
sleep 1

if ! ip netns exec "$PROBE_NS" python3 - "$TARGET_IP" 8000 <<'PY'
import socket
import sys
socket.create_connection((sys.argv[1], int(sys.argv[2])), 2).close()
PY
then
    fail "fixture setup: the TCP service on port 8000 did not start"
fi
echo "test target reachable: 8000 listening, 8001 closed, 8002 filtered, UDP 9999/9998"
sleep 1
for pair in "http:$HTTP_PID" "udp:$UDP_PID" "mdns:$MDNS_PID" "ssdp:$SSDP_PID"; do
    name=${pair%%:*}
    pid=${pair#*:}
    if ! kill -0 "$pid" 2>/dev/null; then
        fail "$name responder exited during startup: $(tail -2 "$WORK/$name.log" | tr '\n' ' ')"
    fi
    echo "--- $name fixture log ---"
    head -3 "$WORK/$name.log"
done

# --- live scans ----------------------------------------------------------
scan_live() { # label technique [extra args...]
    local label=$1
    local technique=$2
    shift 2
    echo "== $label: live $technique scan of $TARGET_IP ports $* =="
    ip netns exec "$PROBE_NS" timeout -s QUIT -k 10 60 "$JAVA_BIN" -jar "$JAR" scan --no-ping \
        --target "$TARGET_IP" --interface "$PROBE_IF" --scan-type "$technique" \
        --max-duration 60 --output "$label" --format json --overwrite "$@" \
        >"$WORK/$label.out" 2>&1
    local code=$?
    if [ $code -eq 124 ] || [ $code -eq 137 ]; then
        # A hang is a failure, never a pass. Print the JVM thread dump that
        # SIGQUIT produced so the blocking frame is visible in the job log.
        echo "--- $label thread dump ---"
        grep -A12 '^"' "$WORK/$label.out" | head -40
        fail "$label: $technique scan hung (bounded at 60s); full output in $WORK/$label.out"
        exit 1
    fi
    if [ $code -ne 0 ]; then
        fail "$label: $technique scan exited $code: $(tail -3 "$WORK/$label.out" | tr '\n' ' ')"
        return 1
    fi
    local report
    report=$(grep -oE 'report: .*' "$WORK/$label.out" | tail -1 | sed 's/^report: //')
    if [ -z "$report" ] || [ ! -f "$report" ]; then
        fail "$label: $technique scan finished but no JSON report was written"
        return 1
    fi
    PORT_REPORT=$report
    pass "$label: live $technique scan completed and exported $report"
    return 0
}

expect_state() { # label port expected technique
    local label=$1
    local port=$2
    local expected=$3
    local technique=$4
    if python3 - "$PORT_REPORT" "$port" "$expected" "$technique" <<'PY'
import json
import sys

path, port, expected, technique = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
with open(path, encoding="utf-8") as handle:
    data = json.load(handle)
rows = [row for row in data.get("results", [])
        if row.get("port") == port and row.get("scanType") == technique]
if not rows:
    print(f"no {technique} result was recorded for port {port}")
    sys.exit(1)
states = sorted({row.get("state") for row in rows})
if expected not in states:
    print(f"port {port} {technique} recorded {states}, expected {expected}")
    sys.exit(1)
print(f"port {port} {technique} -> {expected} ({', '.join(states)})")
PY
    then
        pass "$label: port $port $technique is $expected"
    else
        fail "$label: port $port $technique is not $expected"
    fi
}

echo "== raw IPv4 scans over veth =="
if scan_live syn syn --ports 8000,8001,8002; then
    expect_state "SYN" 8000 open syn
    expect_state "SYN" 8001 closed syn
    expect_state "SYN" 8002 filtered syn
fi
if scan_live ack ack --ports 8000,8001,8002; then
    expect_state "ACK" 8000 unfiltered ack
    expect_state "ACK" 8001 unfiltered ack
    expect_state "ACK" 8002 filtered ack
fi
if scan_live fin fin --ports 8000,8001; then
    expect_state "FIN" 8000 "open|filtered" fin
    expect_state "FIN" 8001 closed fin
fi
if scan_live null null --ports 8001; then
    expect_state "NULL" 8001 closed null
fi
if scan_live xmas xmas --ports 8001; then
    expect_state "XMAS" 8001 closed xmas
fi

echo "== live UDP scan =="
if scan_live udp udp --ports 9998,9999; then
    expect_state "UDP" 9999 open udp
    expect_state "UDP" 9998 closed udp
fi

# --- live multicast discovery -------------------------------------------
multicast_live() { # label protocol
    local label=$1
    local protocol=$2
    echo "== $label: live $protocol discovery on $PROBE_IF =="
    ip netns exec "$PROBE_NS" timeout -s QUIT -k 10 60 "$JAVA_BIN" -jar "$JAR" scan --discover --multicast "$protocol" \
        --interface "$PROBE_IF" --timeout 5000 >"$WORK/$label.out" 2>&1
    local code=$?
    if [ $code -eq 124 ] || [ $code -eq 137 ]; then
        echo "--- $label thread dump ---"
        grep -A12 '^"' "$WORK/$label.out" | head -40
        fail "$label: $protocol discovery hung (bounded at 60s); full output in $WORK/$label.out"
        exit 1
    fi
    if [ $code -ne 0 ]; then
        local message
        message=$(grep -oE 'error: .*' "$WORK/$label.out" | tail -1)
        case "$message" in
            *"unavailable"*|*"not support"*|*"group address"*|*"multicast"*)
                block "$label: $protocol discovery is unavailable in this network: $message"
                ;;
            *)
                fail "$label: $protocol discovery exited $code: $(tail -3 "$WORK/$label.out" | tr '\n' ' ')"
                ;;
        esac
        return
    fi
    if grep -Eq 'Responses +: [1-9][0-9]*' "$WORK/$label.out" \
        && grep -q "$TARGET_IP" "$WORK/$label.out"; then
        pass "$label: live $protocol discovery received a real response from $TARGET_IP"
    else
        fail "$label: live $protocol discovery received no response (see $WORK/$label.out)"
    fi
}

echo "== live multicast discovery =="
multicast_live mdns mdns
multicast_live ssdp ssdp

# --- summary -------------------------------------------------------------
echo
echo "== live verification summary =="
if [ ${#SUMMARY[@]} -gt 0 ]; then
    for line in "${SUMMARY[@]}"; do
        printf '%s\n' "$line"
    done
fi
if [ $FAILURES -gt 0 ]; then
    printf 'RESULT: FAIL (%d failed, %d blocked)\n' "$FAILURES" "$BLOCKERS"
    exit 1
fi
if [ $BLOCKERS -gt 0 ]; then
    printf 'RESULT: BLOCKED (%d blocked) - not verified\n' "$BLOCKERS"
    exit 77
fi
printf 'RESULT: PASS (live raw IPv4, UDP and multicast discovery verified)\n'
exit 0
