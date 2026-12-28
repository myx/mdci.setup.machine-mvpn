#!/usr/bin/env bash
#
# The torrent detector daemon, run against alerts written into an event file, with
# /usr/local/etc, /var and its PATH moved into the check folder and host commands
# as stubs. DETECTOR_SHELL names the shell that runs the daemon, sh where not set.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineDetectorDaemonCheck.XXXXXX" )"
daemonPid=""
trap '[ -z "$daemonPid" ] || kill "$daemonPid" 2> /dev/null || : ; pkill -f "$checkRoot" 2> /dev/null || : ; rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin" "$checkRoot/var/run" "$checkRoot/var/log/suricata" "$checkRoot/etc/bt-block" "$checkRoot/etc/suricata" "$checkRoot/etc/wireguard"
printf '%s\n' '#!/bin/sh' "echo \"\$*\" >> \"$checkRoot/logger.log\"" > "$checkRoot/bin/logger"
printf '%s\n' '#!/bin/sh' "echo \"\$*\" >> \"$checkRoot/curl.args\"" "case \" \$* \" in (*' -H @- '*) cat >> \"$checkRoot/curl.stdin\" ;; esac" "echo '{\"ok\":true,\"ts\":\"1.2\"}'" > "$checkRoot/bin/curl"
printf '%s\n' '#!/bin/sh' "cat \"$checkRoot/sas.txt\"" > "$checkRoot/bin/swanctl"
printf '%s\n' '#!/bin/sh' '[ "$3" != allowed-ips ] || printf "key-1\t10.1.0.2/32\n"' '[ "$3" != endpoints ] || printf "key-1\t198.51.100.7:555\n"' > "$checkRoot/bin/wg"
printf '%s\n' '#!/bin/sh' 'echo vpnhost' > "$checkRoot/bin/hostname"
chmod +x "$checkRoot/bin"/*
# the account of 10.0.0.10 stands first: an address is matched whole, not as a part of another
printf '%s\n' \
	"  remote 'other-pc' @ 203.0.113.10[4500] EAP: 'other-pc' [10.0.0.10]" \
	"  remote 'alice-phone' @ 203.0.113.1[4500] EAP: 'alice-phone' [10.0.0.1]" > "$checkRoot/sas.txt"
printf '%s\n' '[Interface]' '' '#bob-laptop' '[Peer]' 'PublicKey = key-1' 'AllowedIPs = 10.1.0.2/32' > "$checkRoot/etc/wireguard/wg0.conf"
printf '%s\n' 'WG_POOL="10.1.0.0/16"' 'AWG_POOL=""' > "$checkRoot/etc/bt-block/pools.conf"
: > "$checkRoot/etc/suricata/threshold.conf"
sed -e "s|/usr/local/etc/|$checkRoot/etc/|g" -e "s|/var/|$checkRoot/var/|g" -e "s|^export PATH=|export PATH=$checkRoot/bin:|" "$machineRoot/data/os-commands/bt-block-daemon" > "$checkRoot/daemon.sh"
failCount=0

check() {
	if eval "$2" ; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		failCount=$(( failCount + 1 ))
	fi
}

# waits at most ten seconds for the condition to hold
waitFor() {
	local waitCount=0
	until eval "$1" ; do
		waitCount=$(( waitCount + 1 ))
		[ "$waitCount" -lt 100 ] || return 1
		sleep 0.1
	done
}

startDaemon() {
	: > "$checkRoot/logger.log" ; : > "$checkRoot/curl.args" ; : > "$checkRoot/curl.stdin" ; : > "$checkRoot/var/log/suricata/eve.json"
	printf '%s\n' "$@" > "$checkRoot/etc/bt-block/slack.env"
	"${DETECTOR_SHELL:-sh}" "$checkRoot/daemon.sh" < /dev/null > "$checkRoot/daemon.out" 2>&1 &
	daemonPid=$!
	waitFor 'pgrep -f "tail .*$checkRoot" > /dev/null'
	sleep 0.5
}

sendAlert() {
	printf '{"event_type":"alert","in_iface":"%s","src_ip":"%s","dest_ip":"192.0.2.9","dest_port":6881,"alert":{"signature":"BT test"}}\n' "$1" "$2" >> "$checkRoot/var/log/suricata/eve.json"
	waitFor 'grep -q "detected: '"$2"'" "$checkRoot/logger.log"'
}

startDaemon 'BT_SLACK_TOKEN="test-token"' 'BT_SLACK_CHANNEL="C0TEST"'
check "the daemon keeps its pipe under /var/run, and nothing under /tmp" '[ -p "$checkRoot/var/run/bt-block-daemon.fifo" ] && ! grep -q "=/tmp" "$machineRoot/data/os-commands/bt-block-daemon"'
check "an IKE alert is logged with the account and the address of that tunnel address alone" 'sendAlert wan 10.0.0.1 && grep -q "detected: 10.0.0.1 (real: 203.0.113.1) reason: BT test account: alice-phone$" "$checkRoot/logger.log"'
check "a WireGuard alert is logged with the account and the endpoint of its peer" 'sendAlert pcap 10.1.0.2 && grep -q "detected: 10.1.0.2 (real: 198.51.100.7) reason: BT test account: bob-laptop$" "$checkRoot/logger.log"'
check "it reports each alert and its details to the channel that is set" 'waitFor "[ \"\$( grep -c C0TEST \"$checkRoot/curl.args\" )\" = 4 ]"'
check "the token goes to curl on its input, never on its command line" '! grep -q test-token "$checkRoot/curl.args" && grep -q -x "Authorization: Bearer test-token" "$checkRoot/curl.stdin"'
check "a report mentions nobody" '! grep -q -E "<@|<!" "$checkRoot/curl.args"'
check "an alert leaves the threshold file as it was: the address is watched on" '[ ! -s "$checkRoot/etc/suricata/threshold.conf" ]'
kill "$daemonPid"
check "told to stop, it ends, removes its pipe and leaves no tail" 'waitFor "! kill -0 $daemonPid 2> /dev/null" && [ ! -e "$checkRoot/var/run/bt-block-daemon.fifo" ] && waitFor "! pgrep -f \"tail .*$checkRoot\" > /dev/null"'
daemonPid=""

startDaemon 'BT_SLACK_TOKEN="test-token"' 'BT_SLACK_CHANNEL=""'
check "with no channel set it logs the alert and reports nowhere" 'sendAlert wan 10.0.0.1 && sleep 0.5 && [ ! -s "$checkRoot/curl.args" ]'
kill "$daemonPid"
waitFor "! kill -0 $daemonPid 2> /dev/null" || :
daemonPid=""

check "the daemon calls no firewall and ends no session" '! grep -q -E "(^|[^a-z])(ipfw|pfctl)([^a-z]|$)|--terminate|wg set|awg set" "$machineRoot/data/os-commands/bt-block-daemon"'

echo "$failCount failed"
[ "$failCount" = 0 ]
