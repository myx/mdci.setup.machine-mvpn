#!/usr/bin/env bash
# Run here, not on a node. Prints what a node is sent over ssh: both activity captures in one
# connection, cut apart by the markers. $1: the folder of the two captures.

set -e

cat <<'EOF'
set -eu

combinedWorkDir=$(mktemp -d)
trap 'rm -rf "$combinedWorkDir"' EXIT

(
EOF
cat "$1/MvpnActivityCapture.sh"
cat <<'EOF'
) > "$combinedWorkDir/daemon.out" 2>"$combinedWorkDir/daemon.err" &
combinedDaemonPid=$!

(
EOF
cat "$1/MvpnActivityTransportCapture.sh"
cat <<'EOF'
) > "$combinedWorkDir/transport.out" 2>"$combinedWorkDir/transport.err" &
combinedTransportPid=$!

wait "$combinedDaemonPid" 2>/dev/null || true
wait "$combinedTransportPid" 2>/dev/null || true

echo "###MVPN_COMBINED_DAEMON_STDOUT_BEGIN###"
cat "$combinedWorkDir/daemon.out"
echo "###MVPN_COMBINED_DAEMON_STDOUT_END###"
echo "###MVPN_COMBINED_TRANSPORT_STDOUT_BEGIN###"
cat "$combinedWorkDir/transport.out"
echo "###MVPN_COMBINED_TRANSPORT_STDOUT_END###"

echo "###MVPN_COMBINED_DAEMON_STDERR_BEGIN###" >&2
cat "$combinedWorkDir/daemon.err" >&2
echo "###MVPN_COMBINED_DAEMON_STDERR_END###" >&2
echo "###MVPN_COMBINED_TRANSPORT_STDERR_BEGIN###" >&2
cat "$combinedWorkDir/transport.err" >&2
echo "###MVPN_COMBINED_TRANSPORT_STDERR_END###" >&2
EOF
