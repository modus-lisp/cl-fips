#!/bin/sh
# run-real-node.sh -- cl-fips against a REAL upstream `fips` node over TCP.
#
#   FIPS_BIN=/path/to/fips scripts/run-real-node.sh [SECS]
#
# FIPS_BIN is the daemon built from jmcorgan/fips @ 57bc510 (`cargo build
# --release`; the bluer dependency needs libdbus-1 headers, e.g. a local build of
# dbus 1.14 on PKG_CONFIG_PATH).  Without FIPS_BIN this prints SKIPPED and exits 0.
#
# Two arms, each with a fresh node and fresh keys (test/real-node-test.lisp):
#   dial    the node listens on 127.0.0.1:<ephemeral>; Lisp dials it (IK initiator)
#   accept  Lisp listens on 127.0.0.1:<ephemeral>; the node dials it as a static
#           peer (Lisp is the IK responder)
# Each arm passes when the Lisp side completes the handshake and receives a
# TreeAnnounce and a Heartbeat, AND the node's own log says: the peer was
# promoted to active, it received our heartbeats, it processed our MMP
# ReceiverReports, it resent no TreeAnnounce/FilterAnnounce as unconfirmed, it
# never removed the peer, it aborted no rekey -- and, for SECS >= 140, that a
# rekey completed (its initiator cutover, or its K-bit promotion of ours).
# A third arm is the negative control (ReceiverReports off; see below).  Everything binds
# loopback; the node has TUN and DNS off and its control socket in the temp dir.
set -u
SECS=${1:-20}
if [ -z "${FIPS_BIN:-}" ] || [ ! -x "${FIPS_BIN:-}" ]; then
  echo "SKIPPED: set FIPS_BIN to an upstream fips binary (jmcorgan/fips @ 57bc510)"
  exit 0
fi
HERE=$(cd "$(dirname "$0")/.." && pwd)
DIR=$(mktemp -d /tmp/cl-fips-real-node.XXXXXX)
RUN="${LISP:-sbcl} --script $HERE/test/real-node-test.lisp"
free_port() { python3 -I -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
fail=0

node_yaml() {  # $1 file, $2 tcp port, $3 optional peer port
  {
    echo "node:"
    echo "  identity:"
    echo "    nsec: \"$(head -1 "$DIR/node.key")\""
    echo "  log_level: trace"
    echo "  control:"
    echo "    socket_path: \"$DIR/control.sock\""
    echo "  native_api:"
    echo "    enabled: true"
    echo "    socket_path: \"$DIR/api.sock\""
    echo "tun:"
    echo "  enabled: false"
    echo "dns:"
    echo "  enabled: false"
    echo "transports:"
    echo "  tcp:"
    echo "    bind_addr: \"127.0.0.1:$2\""
    if [ -n "${3:-}" ]; then
      echo "peers:"
      echo "  - npub: \"$(cat "$DIR/lisp.npub")\""
      echo "    alias: \"cl-fips\""
      echo "    addresses:"
      echo "      - transport: tcp"
      echo "        addr: \"127.0.0.1:$3\""
    fi
  } > "$1"
}

check_echo() {  # $1 lisp log
  [ -x "$ECHO_BIN" ] && [ "${CL_FIPS_ECHO:-on}" != "off" ] || return 0
  ok=$(grep -c "FSP echo OK" "$1"); bad=$(grep -c "FSP echo MISMATCH" "$1")
  if [ "$bad" -ge 1 ]; then echo "  FAIL: $bad echo replies did not match what we sent"; fail=1
  elif [ "$ok" -ge 1 ]; then echo "  echo: the node returned $ok of our probes from port 4600, byte for byte"
  else echo "  FAIL: no echo reply from the node on port 4600"; fail=1; fi
}

check_node_log() {  # $1 arm, $2 log
  addr=$(cat "$DIR/node.addr")
  if grep -q "node_addr: $addr" "$2"; then echo "  node_addr matches cl-fips node-addr ($addr)"
  else echo "  FAIL: node_addr in the log is not $addr"; fail=1; fi
  if grep -q "Connection promoted to active peer" "$2"; then echo "  node: peer promoted to active"
  else echo "  FAIL: node never promoted the peer"; fail=1; fi
  hb=$(grep -c "Received heartbeat" "$2")
  if [ "$hb" -ge 1 ]; then echo "  node: received $hb heartbeats from Lisp"
  else echo "  FAIL: node logged no heartbeat from Lisp"; fail=1; fi
  rr=$(grep -c "Processed ReceiverReport" "$2")
  if [ "$rr" -ge 1 ]; then echo "  node: processed $rr ReceiverReports from Lisp"
  else echo "  FAIL: node processed no ReceiverReport from Lisp"; fail=1; fi
  un=$(grep -c "Resending unconfirmed" "$2")
  if [ "$un" -eq 0 ]; then echo "  node: no unconfirmed TreeAnnounce/FilterAnnounce resent (run ${SECS}s; the fallback is 30 s)"
  else echo "  FAIL: node resent $un unconfirmed announces"; grep "Resending unconfirmed" "$2" | sed 's/^/    /' | cut -c1-200; fail=1; fi
  # Routing (CL_FIPS_ROUTING, on by default): the node must accept our
  # TreeAnnounce as a verified, semantically valid declaration, and our
  # FilterAnnounce as coming from a tree peer.
  if [ "${CL_FIPS_ROUTING:-on}" != "off" ]; then
    # the node logs npubs abbreviated as first-9 "..." last-4
    np=$(cat "$DIR/lisp.npub" 2>/dev/null)
    ab="$(printf %s "$np" | cut -c1-9)...$(printf %s "$np" | tail -c 4)"
    # the node names the peer by its npub, or by the alias in its config ("cl-fips")
    if grep -qE "Processed TreeAnnounce from=($ab|cl-fips) " "$2"; then
      echo "  node: processed our TreeAnnounce (signature and ancestry accepted)"
    else echo "  FAIL: node did not process a TreeAnnounce from Lisp"; fail=1; fi
    if grep -qE "Received FilterAnnounce from=($ab|cl-fips) .*tree_peer=true" "$2"; then
      echo "  node: received our FilterAnnounce from a tree peer"
    else echo "  FAIL: node did not record our FilterAnnounce as a tree peer's"; fail=1; fi
  else
    if grep -q "Resending unconfirmed TreeAnnounce" "$2"; then echo "  (routing off: node resends TreeAnnounce as expected)"; fi
  fi
  # End-to-end session (CL_FIPS_FSP, on by default): the node must establish the
  # XK session as responder and decrypt our DataPackets (dst_port 256 is the IPv6
  # shim; the shim rejects our non-IPv6 probe, which is logged after decryption).
  if [ "${CL_FIPS_FSP:-on}" != "off" ]; then
    if grep -q "Session established (responder, XK)" "$2"; then echo "  node: FSP session established (responder, XK)"
    else echo "  FAIL: node did not establish an FSP session"; fail=1; fi
    if [ -x "$ECHO_BIN" ]; then
      dp=$(grep -c "Native API flow closed by its client local=4600" "$2")
      if [ "$dp" -ge 1 ]; then echo "  node: native-echo served $dp DataPackets from Lisp on port 4600"
      else echo "  FAIL: node served no DataPacket from Lisp on port 4600"; fail=1; fi
    else
      dp=$(grep -c "IPv6 shim decompression failed.*len=15" "$2")
      if [ "$dp" -ge 1 ]; then echo "  node: decrypted and dispatched $dp DataPackets from Lisp (15-byte probes)"
      else echo "  FAIL: node decrypted no DataPacket from Lisp"; fail=1; fi
    fi
  fi
  # Our FSP rekey (started at CL_FIPS_FSP_REKEY_AT, default 60 s): the node must
  # complete it as responder and promote the new session when our first frame
  # under it authenticates.  Only checked on runs long enough to reach it.
  if [ "${CL_FIPS_FSP_REKEY_AT:-60}" != "off" ] && [ "$SECS" -ge 90 ] && [ "${CL_FIPS_FSP:-on}" != "off" ]; then
    if grep -q "FSP rekey: completed XK as responder" "$2" && grep -q "FSP rekey cutover complete, promoting new session" "$2"; then
      echo "  node: completed our FSP rekey and promoted the new session"
    else echo "  FAIL: node did not complete our FSP rekey"; fail=1; fi
  fi
  if grep -qE "Removing peer|Peer removed" "$2"; then echo "  FAIL: node removed the peer"; fail=1
  else echo "  node: never removed the peer"; fi
  if grep -q "FMP rekey aborted" "$2"; then echo "  FAIL: node aborted an FMP rekey"; fail=1; fi
  rk=$(grep -cE "Rekey cutover complete \(initiator\)|K-bit flip promoting new session" "$2")
  if [ "$rk" -ge 1 ]; then echo "  node: $rk rekey(s) completed (cutover / K-bit promotion)"
  elif [ "$SECS" -ge 140 ]; then echo "  FAIL: a ${SECS}s run completed no rekey on the node"; fail=1
  else echo "  node: no rekey in ${SECS}s (both sides rekey at ~105-135 s; run >= 140 s to check)"; fi
}

# native-echo (upstream examples/): holds node port 4600 and returns what it gets.
ECHO_BIN="${ECHO_BIN:-$(dirname "$FIPS_BIN")/examples/native-echo}"
EP=""
start_echo() {  # $1 arm; after the node's native API socket exists
  if [ ! -x "$ECHO_BIN" ]; then echo "  (native-echo not built at $ECHO_BIN: probes go to the IPv6 shim)"; return; fi
  i=0; until [ -S "$DIR/api.sock" ] || [ $i -ge 50 ]; do sleep 0.2; i=$((i+1)); done
  "$ECHO_BIN" "$DIR/api.sock" 4600 > "$DIR/echo-$1.log" 2>&1 &
  EP=$!
  # the probes must not start before the echo holds port 4600
  i=0; until grep -q "accepting on port" "$DIR/echo-$1.log" 2>/dev/null || [ $i -ge 50 ]; do sleep 0.2; i=$((i+1)); done
}

$RUN keygen "$DIR" || { echo "FAIL: keygen"; exit 1; }

# --- dial: Lisp initiator -> node -------------------------------------------------
P=$(free_port)
node_yaml "$DIR/dial.yaml" "$P"
"$FIPS_BIN" -c "$DIR/dial.yaml" > "$DIR/node-dial.log" 2>&1 &
NP=$!
i=0; until grep -q "TCP accept loop starting" "$DIR/node-dial.log" || [ $i -ge 50 ]; do sleep 0.2; i=$((i+1)); done
start_echo dial
# node-initiated data: once the session is up, a local client opens a flow from the
# node to our npub (port 4700) and sends one datagram; it reaches us over the session
SEND_BIN="${SEND_BIN:-$(dirname "$FIPS_BIN")/examples/native-send}"
if [ -x "$SEND_BIN" ] && [ "${CL_FIPS_NODE_SEND:-on}" != "off" ]; then
  ( i=0; until grep -q "Session established" "$DIR/node-dial.log" 2>/dev/null || [ $i -ge 150 ]; do sleep 0.2; i=$((i+1)); done
    sleep 3
    "$SEND_BIN" "$DIR/api.sock" "$(cat "$DIR/lisp.npub")" 4700 "from-node-hello" > "$DIR/send.log" 2>&1 ) &
fi
echo "== dial (node on 127.0.0.1:$P)"
timeout $((SECS + 60)) $RUN dial "$DIR" "$P" "$SECS" > "$DIR/lisp-dial.log" 2>&1 || fail=1
sleep 1; kill $NP 2>/dev/null; wait $NP 2>/dev/null; [ -n "$EP" ] && kill $EP 2>/dev/null; EP=""
grep -E "HANDSHAKE|msg_types|remote static|PASS|FAIL" "$DIR/lisp-dial.log" | sed 's/^/  /'
check_echo "$DIR/lisp-dial.log"
if [ -x "$SEND_BIN" ] && [ "${CL_FIPS_NODE_SEND:-on}" != "off" ]; then
  if grep -q 'FSP DataPacket from the node src_port=.* dst_port=4700 data="from-node-hello"' "$DIR/lisp-dial.log"; then
    echo "  node-initiated: the node's flow reached us, byte for byte (port 4700)"
  else echo "  FAIL: no node-initiated DataPacket reached us on port 4700"; fail=1; fi
fi
check_node_log dial "$DIR/node-dial.log"

# --- accept: node initiator -> Lisp ------------------------------------------------
P=$(free_port); LP=$(free_port)
node_yaml "$DIR/accept.yaml" "$P" "$LP"
timeout $((SECS + 120)) $RUN accept "$DIR" "$LP" "$SECS" > "$DIR/lisp-accept.log" 2>&1 &
AP=$!
i=0; until grep -q LISTENING "$DIR/lisp-accept.log" || [ $i -ge 300 ]; do sleep 0.2; i=$((i+1)); done
echo "== accept (Lisp on 127.0.0.1:$LP)"
"$FIPS_BIN" -c "$DIR/accept.yaml" > "$DIR/node-accept.log" 2>&1 &
NP=$!
i=0; until grep -q "TCP accept loop starting" "$DIR/node-accept.log" || [ $i -ge 50 ]; do sleep 0.2; i=$((i+1)); done
start_echo accept
wait $AP || fail=1
kill $NP 2>/dev/null; wait $NP 2>/dev/null; [ -n "$EP" ] && kill $EP 2>/dev/null; EP=""
grep -E "HANDSHAKE|msg_types|remote static|PASS|FAIL" "$DIR/lisp-accept.log" | sed 's/^/  /'
check_echo "$DIR/lisp-accept.log"
check_node_log accept "$DIR/node-accept.log"

# --- control: dial again with ReceiverReports OFF -----------------------------------
# The negative control for the report checks above: the same dial, SenderReports
# still on, ReceiverReports off.  The node must then process no ReceiverReport
# and resend its TreeAnnounce / FilterAnnounce as unconfirmed (delivery.rs
# FALLBACK_MS = 30 s), so this arm needs ~40 s whatever SECS is.  If it does
# NOT see that, the checks above cannot fail, and the script fails.
CSECS=${CONTROL_SECS:-40}
P=$(free_port)
node_yaml "$DIR/control.yaml" "$P"
"$FIPS_BIN" -c "$DIR/control.yaml" > "$DIR/node-control.log" 2>&1 &
NP=$!
i=0; until grep -q "TCP accept loop starting" "$DIR/node-control.log" || [ $i -ge 50 ]; do sleep 0.2; i=$((i+1)); done
start_echo control
echo "== control: dial with ReceiverReports off (CL_FIPS_REPORTS=no-rr, ${CSECS}s)"
CL_FIPS_REPORTS=no-rr timeout $((CSECS + 60)) $RUN dial "$DIR" "$P" "$CSECS" > "$DIR/lisp-control.log" 2>&1
sleep 1; kill $NP 2>/dev/null; wait $NP 2>/dev/null; [ -n "$EP" ] && kill $EP 2>/dev/null; EP=""
grep -E "REPORTS|HANDSHAKE|PASS|FAIL" "$DIR/lisp-control.log" | sed 's/^/  /'
crr=$(grep -c "Processed ReceiverReport" "$DIR/node-control.log")
cun=$(grep -c "Resending unconfirmed" "$DIR/node-control.log")
echo "  node: processed $crr ReceiverReports, resent $cun unconfirmed announces"
if [ "$crr" -eq 0 ] && [ "$cun" -ge 1 ]; then
  echo "  control answered: without ReceiverReports the node's announces go unconfirmed"
  grep "Resending unconfirmed" "$DIR/node-control.log" | sed 's/^.*Z //' | cut -c1-160 | sed 's/^/    /'
else echo "  FAIL: the control did not change the node's behaviour"; fail=1; fi

if ss -ltn 2>/dev/null | grep -q -E "127.0.0.1:($P|$LP) "; then echo "FAIL: a port is still listening"; fail=1; fi
echo "logs: $DIR"
[ $fail -eq 0 ] && echo "REAL-NODE: PASS" || echo "REAL-NODE: FAIL"
exit $fail
