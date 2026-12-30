#!/usr/bin/env bash
#
# The operator tool, MvpnTools with its sh-lib and help, speaks of this
# service: no swan outside strongSwan, and no old file named. No host and no project is read: a capture
# script runs with /usr/local/etc moved into the check folder and host commands
# as stubs.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
libRoot="$machineRoot/sh-lib"
helpText="$libRoot/help/Help.MvpnTools.help.md"
toolFiles=( "$machineRoot"/sh-scripts/MvpnTools.fn.sh "$libRoot"/Mvpn*.sh "$libRoot"/Mvpn*.include "$libRoot"/Mvpn*.awk "$libRoot"/help/Help.MvpnTools.* )
[ -f "$helpText" ] && [ -f "$libRoot/MvpnActivityProbe.include" ] || { echo 'FAIL no operator tooling to check' ; exit 1 ; }
failCount=0

check() {
	if eval "$2" ; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		failCount=$(( failCount + 1 ))
	fi
}

oldLines="$( grep -n -E '(Remote)?Swan[A-Z]|sh-lib/Swan' "${toolFiles[@]}" | grep -v -E 'strongSwan' || [ $? -eq 1 ] )"
check "no file of the tool sources or names a RemoteSwanTools or sh-lib/Swan file" '[ -z "$oldLines" ] || { printf "%s\n" "$oldLines" | sed -n 1,5p ; false ; }'
swanLines="$( sed -E -e 's/strongSwan|swanctl//g' "${toolFiles[@]}" | grep -i -e swan || [ $? -eq 1 ] )"
check "no name, message, setting, path or help line says swan" '[ -z "$swanLines" ] || { printf "%s\n" "$swanLines" | sed -n 1,5p ; false ; }'

for toolFile in "$machineRoot"/sh-scripts/MvpnTools.fn.sh "$libRoot"/Mvpn*.sh "$libRoot"/Mvpn*.include "$libRoot"/help/Help.MvpnTools.include ; do
	check "${toolFile##*/} parses" 'bash -n "$toolFile"'
done

# $1 include, $2 function, the rest its arguments, with an empty task list
noTargets(){
	bash -c '. "$1" ; shift ; "$@"' check "$libRoot/$1" "${@:2}" 2>&1 || :
}
check "the activity probe with no target says it is a node of this service" '[ "$( noTargets MvpnActivityProbe.include MvpnActivityProbe "$libRoot" 45 false "" "" )" = "MvpnActivityProbe: No mvpn-node targets selected." ]'
check "the runtime status with no target says the same" '[ "$( noTargets MvpnActivityProbe.include MvpnRuntimeStatus "$libRoot" 45 false "" )" = "MvpnRuntimeStatus: No mvpn-node targets selected." ]'
check "the torrent detector with no target says the same" '[ "$( noTargets MvpnTorrentDetect.include MvpnTorrentDetect "$libRoot" 45 false "" )" = "MvpnTorrentDetect: No mvpn-node targets selected." ]'

# the markers one script writes and the other cuts its answer by
sentMarkers="$( grep -h -o -E '###[A-Z]+_COMBINED_[A-Z_]+###' "$libRoot/MvpnActivityCombinedCapture.sh" | sort -u )"
readMarkers="$( grep -h -o -E '###[A-Z]+_COMBINED_[A-Z_]+###' "$libRoot/MvpnActivityProbe.include" | sort -u )"
check "the probe reads the markers the capture writes, under this service's name" '[ -n "$sentMarkers" ] && [ "$sentMarkers" = "$readMarkers" ] && case "$sentMarkers" in (*"###MVPN_COMBINED_"*) true ;; (*) false ;; esac'

check "the help selects the nodes by a keyword of the package" 'grep -q -F -e "--select-merged-keywords mvpn" "$helpText" && grep -q -E "^[[:space:]]+mvpn \\\\" "$machineRoot/project.inf"'
for stateName in activity-monitor torrent-monitor ; do
	check "the help names the $stateName folder the tool writes" 'grep -q -F ".local/temp/setup.machine-mvpn/$stateName" "$helpText" && grep -q -F ".local/temp/setup.machine-mvpn/$stateName" "$libRoot"/Mvpn*.include'
done

checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineOperatorCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin" "$checkRoot/etc/mvpn"
printf '%s\n' '#!/bin/sh' '[ "$1" != -l ] || echo wan' > "$checkRoot/bin/ifconfig"
printf '%s\n' '#!/bin/sh' "echo \"\$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/timeout"
for stubName in wg awg swanctl ; do
	printf '%s\n' '#!/bin/sh' > "$checkRoot/bin/$stubName"
done
chmod +x "$checkRoot/bin"/*

# $1 capture script: what a node is sent for it
nodeScript(){
	case "$1" in
		MvpnActivityCombinedCapture.sh) bash "$libRoot/$1" "$libRoot" ;;
		*) cat "$libRoot/$1" ;;
	esac
}

# $1 capture script: the filter it gives the capture on wan
wanFilter(){
	: > "$checkRoot/calls.log"
	nodeScript "$1" | sed "s|/usr/local/etc/|$checkRoot/etc/|g" | PATH="$checkRoot/bin:$PATH" bash -s > "$checkRoot/run.out" 2>&1 || :
	sed -n 's/^.* -i wan (ip or ip6) and not //p' "$checkRoot/calls.log"
}
for captureName in MvpnActivityTransportCapture.sh MvpnActivityCombinedCapture.sh ; do
	rm -f -- "$checkRoot"/etc/mvpn/*.conf
	check "$captureName leaves out no port the host has not written" '[ "$( wanFilter "$captureName" )" = "(udp port 500 or udp port 4500 or proto 50 or port 655)" ]'
	printf '%s\n' mvpnName=vpn.example.test mvpnSshPort=2222 > "$checkRoot/etc/mvpn/machine.conf"
	printf '%s\n' mvpnWireguardPort=4322 mvpnWireguardPoolIpv4=10.1.0.0/17 > "$checkRoot/etc/mvpn/wireguard.conf"
	printf '%s\n' mvpnAmneziawgPort=4321 mvpnAmneziawgPoolIpv4=10.2.0.0/17 > "$checkRoot/etc/mvpn/amneziawg.conf"
	check "$captureName leaves out the ssh and tunnel ports the install wrote" '[ "$( wanFilter "$captureName" )" = "(udp port 500 or udp port 4500 or proto 50 or port 655 or tcp port 2222 or udp port 4322 or udp port 4321)" ]'
done
check "no text says the torrent monitor is keyed by tunnel IP" '! grep -q -i -E "keyed by tunnel IP|tunnel-IP rows|IPs confirmed|an IP (not )?seen" "$helpText" "$libRoot/MvpnTorrentDetect.include"'

# the tool run against stubs: a copy of its library stands as the workspace, ssh answers from a file
appRoot="$checkRoot/app"
appLib="$appRoot/source/myx/mdci-packages-myx/setup.machine-mvpn/sh-lib"
mkdir -p "$appLib" "$checkRoot/ssh-bin" "$checkRoot/etc/vpnmanager/accounts"
cp "$libRoot"/Mvpn* "$appLib/"
printf '%s\n' '#!/bin/sh' 'cat > /dev/null' "cat \"$checkRoot/ssh.out\" ; exit \"\$( cat \"$checkRoot/ssh.status\" )\"" > "$checkRoot/ssh-bin/ssh"
chmod +x "$checkRoot/ssh-bin/ssh"
taskRow='node-one host.example.test:22'

# $1 include, $2 function, the rest its arguments
runTool(){
	MMDAPP="$appRoot" PATH="$checkRoot/ssh-bin:$PATH" bash -c 'set -e ; . "$1" ; shift ; "$@"' check "$appLib/$1" "${@:2}" 2>&1
}

printf '0\n' > "$checkRoot/ssh.status"
printf '%s\tDHT_CONFIRMED\t10.0.0.2\tn\tm\n' alice bob > "$checkRoot/ssh.out"
startSecond="$SECONDS"
topOutput="$( runTool MvpnTorrentDetect.include MvpnTorrentDetect "$appLib" 20 true "$taskRow" --top 1 --monitor 7 || : )"
check "a probe whose caller reads a pipe returns with its nodes, not with its time limit" '[ $(( SECONDS - startSecond )) -lt 30 ]'
check "a monitor round keeps every account and shows the top ones" '[ "$( grep -c . "$appRoot/.local/temp/setup.machine-mvpn/torrent-monitor/account-table.tsv" )" = 2 ] && [ "$( printf "%s\n" "$topOutput" | grep -c "^- " )" = 1 ]'
check "a probe leaves no work folder" '[ -z "$( find "$appRoot/.local/temp/setup.machine-mvpn" -name "probe.*" )" ]'
: > "$checkRoot/ssh.out"
printf '255\n' > "$checkRoot/ssh.status"
check "a node that ends with a failure and says nothing is warned about" 'case "$( runTool MvpnTorrentDetect.include MvpnTorrentDetect "$appLib" 2 false "$taskRow" )" in (*"WARNING: node-one"*) true ;; (*) false ;; esac'
check "an address written short keeps its own /56 prefix" '[ "$( awk -v hosts="2001:db8::1" -f "$libRoot/MvpnActivityHostPrefix.awk" )" = "$( printf "1\t2001:0db8:0000:0000::/56" )" ]'

printf '%s\t%s\t1\t192.0.2.1\n' AGG_DIRECTIONS alice > "$checkRoot/agg.tsv"
check "a detailed report goes on past a login with few prefixes" 'case "$( runTool MvpnActivityProbe.include MvpnActivityReportFormat --activity "$checkRoot/agg.tsv" --detail )" in (*"# Most Traffic"*) true ;; (*) false ;; esac'

# a host with one login on a pool outside 10/8, with an IPv6 address too
printf '%s\n' '{"alice":{"wg-private":"alicekey"}}' > "$checkRoot/etc/vpnmanager/accounts/alice.account.json"
printf '%s\n' '#!/bin/sh' '[ "$1" = -l ] && echo wg0' > "$checkRoot/bin/ifconfig"
printf '%s\n' '#!/bin/sh' 'if [ "$1" = pubkey ] ; then echo alicepub ; else printf "iface\nalicepub\tpsk\tendpoint\t172.16.0.2/32,fd00::2/128\t0\t0\t0\toff\n" ; fi' > "$checkRoot/bin/wg"
printf '%s\n' '#!/bin/sh' 'shift ; exec "$@"' > "$checkRoot/bin/timeout"
printf '%s\n' '#!/bin/sh' "cat \"$checkRoot/packets\"" > "$checkRoot/bin/tcpdump"
chmod +x "$checkRoot/bin"/*

# $1 capture script: what it answers for the packets
captured(){
	nodeScript "$1" | sed "s|/usr/local/etc/|$checkRoot/etc/|g" | PATH="$checkRoot/bin:$PATH" bash -s -- 1 2> "$checkRoot/run.err" || :
}
# hex of: find_node
printf '%s\n' '10:00:00.000001 IP 172.16.0.2.5000 > 192.0.2.1.6881: UDP, length 9' '	0x0000:  7878 7878' '10:00:00.000002 IP6 fd00::9.5000 > fd00::8.6881: UDP, length 9' '	0x0000:  6669 6e64 5f6e 6f64 65' > "$checkRoot/packets"
check "a packet of another address is not taken for the one before it" '[ -z "$( captured MvpnTorrentDetectCapture.sh )" ]'
printf '%s\n' '10:00:00.000001 IP6 fd00::2.5000 > 2001:db8::1.6881: UDP, length 9' '	0x0000:  6669 6e64 5f6e 6f64 65' > "$checkRoot/packets"
check "a login is found by any of its tunnel addresses" 'case "$( captured MvpnTorrentDetectCapture.sh )" in ("alice	DHT_CONFIRMED	fd00::2	"*) true ;; (*) false ;; esac'
printf '%s\n' '10:00:00.000001 IP 172.16.0.2 > 192.0.2.1: ICMP echo request, id 1, seq 1, length 64' > "$checkRoot/packets"
for captureName in MvpnActivityTransportCapture.sh MvpnActivityCombinedCapture.sh ; do
	check "$captureName counts a packet with no port" 'case "$( captured "$captureName" )" in (*"alice	other	192.0.2.1		64"*) true ;; (*) false ;; esac'
done

# MvpnTools itself, its arguments and its probes: two nodes, each runs what it is sent against the stubs
mkdir -p "$appRoot/source/myx/mdci-packages-myx/setup.machine-mvpn/sh-scripts"
cp "$machineRoot/sh-scripts/MvpnTools.fn.sh" "$appRoot/source/myx/mdci-packages-myx/setup.machine-mvpn/sh-scripts/"
echo '# sent-from-the-transport-capture' >> "$appLib/MvpnActivityTransportCapture.sh"
printf '%s\n' '#!/bin/sh' "tee \"$checkRoot/sent.sh\" | sed \"s|/usr/local/etc/|$checkRoot/etc/|g\" | PATH=\"$checkRoot/bin:\$PATH\" bash -s -- 1" > "$checkRoot/ssh-bin/ssh"
printf '%s\n' '#!/bin/sh' 'case "$1 $3" in pubkey*) echo alicepub ;; "show dump") printf "iface\nalicepub\tpsk\t192.0.2.7:5000\t172.16.0.2/32\t%s\t100\t200\toff\n" "$(date +%s)" ;; esac' > "$checkRoot/bin/wg"
printf '%s\n' '10:00:00.000001 IP 172.16.0.2.5000 > 198.51.100.1.443: tcp 900' > "$checkRoot/packets"
printf '%s\n' \
	'set -e' \
	'DistroSystemContext(){ :; }' \
	'Require(){ :; }' \
	'Distro(){ printf "node-one one.example.test:22\nnode-two two.example.test:22\n" ; }' \
	'# as the real one: takes the selector at the front, hands the rest back after --select-from-env' \
	'ListDistroProjects(){ shift 2 ; while [ "$1" = --select-merged-keywords ] ; do shift 2 ; done ; MDSC_SELECT_PROJECTS=p MvpnTools --select-from-env "$@" ; }' \
	'. "$MMDAPP/source/myx/mdci-packages-myx/setup.machine-mvpn/sh-scripts/MvpnTools.fn.sh"' \
	'MvpnTools "$@"' > "$checkRoot/drive.sh"

# the arguments of MvpnTools: what it prints
mvpnTools(){
	MMDAPP="$appRoot" MDLT_ORIGIN="$checkRoot" PATH="$checkRoot/ssh-bin:$PATH" bash "$checkRoot/drive.sh" "$@" 2> "$checkRoot/tool.err" || cat "$checkRoot/tool.err"
}
# $1 output, $2 a whole line of it
holds(){ printf '%s\n' "$1" | grep -q -x -F -e "$2" ; }

toolOutput="$( mvpnTools --activity-probe --select-merged-keywords mvpn --probe-time 1 )"
check "options may follow a selector that follows the subcommand" 'holds "$toolOutput" "AGG_TRAFFIC	alice	1800	0"'
check "the probe joins the rows of both nodes" 'holds "$toolOutput" "AGG_DIRECTIONS	alice	1	198.51.100.1" && holds "$toolOutput" "AGG_PROTOCOL	CLIENT_IN	WireGuard	1800	0"'
check "a node is sent the captures as their files are" 'grep -q -x -F "# sent-from-the-transport-capture" "$checkRoot/sent.sh"'
toolOutput="$( mvpnTools --select-merged-keywords mvpn --activity-probe-report --probe-time 1 --monitor --format text )"
check "the subcommand may follow the selector, and a monitor round is kept" 'holds "$toolOutput" "MOST TRAFFIC:" && [ -f "$appRoot/.local/temp/setup.machine-mvpn/activity-monitor/round-1/DONE" ]'
toolOutput="$( mvpnTools --runtime-status --select-merged-keywords mvpn )"
check "the runtime status joins the daemon rows of both nodes" 'holds "$toolOutput" "AGG_TRAFFIC	alice	200	400"'
check "an option of a report is refused without one" 'holds "$( mvpnTools --activity-probe --select-merged-keywords mvpn --top 3 )" "MvpnTools: ERROR: --top only applies to a -report variant"'
check "a word that belongs to nothing is refused" 'holds "$( mvpnTools --activity-probe junk )" "MvpnTools: ERROR: unknown argument: junk (see --help)"'
printf '%s\n' '10:00:00.000001 IP 172.16.0.2.5000 > 198.51.100.1.6881: UDP, length 9' '	0x0000:  6669 6e64 5f6e 6f64 65' > "$checkRoot/packets"
toolOutput="$( mvpnTools --torrent-detect --select-merged-keywords mvpn --probe-time 1 )"
check "the torrent detector joins the rows of both nodes" '[ "$( printf "%s\n" "$toolOutput" | sed -E "s/[0-9]{2}:[0-9]{2} UTC/TIME/" )" = "$( printf "alice\tTIME\t\t172.16.0.2\t%s\tWG key match" "$( hostname )" )" ]'

# a node with no accounts folder: ssh and tunnels stand, nothing to name
captureErrors(){
	nodeScript "$1" | sed "s|/usr/local/etc/|$checkRoot/no-accounts/|g" | PATH="$checkRoot/bin:$PATH" bash -s -- 1 2> "$checkRoot/run.err"
}
check "the capture of a node with no accounts folder ends with an empty result" 'emptyOutput="$( captureErrors MvpnActivityCapture.sh )" && [ -z "$emptyOutput" ] && [ ! -s "$checkRoot/run.err" ]'
check "the combined capture of such a node has no daemon row and no daemon error" 'combinedOutput="$( captureErrors MvpnActivityCombinedCapture.sh )" && [ -z "$( printf "%s\n" "$combinedOutput" | sed -n "/_DAEMON_STDOUT_BEGIN/,/_DAEMON_STDOUT_END/p" | sed "/^###/d" )" ] && [ -z "$( sed -n "/_DAEMON_STDERR_BEGIN/,/_DAEMON_STDERR_END/p" "$checkRoot/run.err" | sed "/^###/d" )" ]'

# several peers of both tunnels, known and unknown, and the awk processes a capture starts for them
mkdir -p "$checkRoot/join-bin" "$checkRoot/join-etc/vpnmanager/accounts"
printf '%s\n' '{"alice":{"wg-private":"alicekey","awg-private":"aliceawg","exit-node":"exit-one"},"bob":{"wg-private":"bobkey"},"carol":{"wg-private":"carolkey"},"dave":{"wg-private":"davekey"},"erin":{"wg-private":"erinkey"}}' > "$checkRoot/join-etc/vpnmanager/accounts/all.account.json"
printf '%s\n' '#!/bin/sh' '[ "$1" != -l ] || echo wg0 awg0' > "$checkRoot/join-bin/ifconfig"
printf '%s\n' '#!/bin/sh' 'if [ "$1" = pubkey ] ; then echo "pub-$( cat )" ; else cat "'"$checkRoot"'/$2.dump" ; fi' > "$checkRoot/join-bin/wg"
cp "$checkRoot/join-bin/wg" "$checkRoot/join-bin/awg"
printf '%s\n' '#!/bin/sh' 'shift ; exec "$@"' > "$checkRoot/join-bin/timeout"
printf '%s\n' '#!/bin/sh' "cat \"$checkRoot/join-packets\"" > "$checkRoot/join-bin/tcpdump"
printf '%s\n' '#!/bin/sh' > "$checkRoot/join-bin/swanctl"
printf '%s\n' '#!/bin/sh' "echo >> \"$checkRoot/awk.log\"" "exec $( command -v awk ) \"\$@\"" > "$checkRoot/join-bin/awk"
chmod +x "$checkRoot/join-bin"/*

nowSecond="$( date +%s )"
# $1 interface, the rest its peers: key, endpoint, allowed addresses, handshake age or "never", rx, tx
peerDump(){
	local dumpFile="$checkRoot/$1.dump" ; shift
	echo interface > "$dumpFile"
	while [ "$#" -gt 0 ] ; do
		printf '%s\tpsk\t%s\t%s\t%s\t%s\t%s\toff\n' "$1" "$2" "$3" "$( [ "$4" = never ] && echo 0 || echo $(( nowSecond - $4 )) )" "$5" "$6" >> "$dumpFile"
		shift 6
	done
}
# $1 capture script: its rows, and one line in awk.log for each awk it started
joined(){
	: > "$checkRoot/awk.log"
	nodeScript "$1" | sed "s|/usr/local/etc/|$checkRoot/join-etc/|g" | PATH="$checkRoot/join-bin:$PATH" bash -s -- 1 2> "$checkRoot/run.err"
}
# $1 capture script: the awk processes of the last dumps written
awkCount(){ joined "$1" > /dev/null ; grep -c '' "$checkRoot/awk.log" ; }

: > "$checkRoot/join-packets"
peerDump wg0 pub-alicekey 192.0.2.7:5000 172.16.0.2/32,fd00::2/128 1 100 200
peerDump awg0 pub-aliceawg 192.0.2.11:2 10.2.0.2/32 1 7 8
oneActivity="$( awkCount MvpnActivityCapture.sh )"
oneTransport="$( awkCount MvpnActivityTransportCapture.sh )"
oneTorrent="$( awkCount MvpnTorrentDetectCapture.sh )"
peerDump wg0 \
	pub-alicekey 192.0.2.7:5000 172.16.0.2/32,fd00::2/128 1 100 200 \
	pub-nobody 192.0.2.8:5000 172.16.0.3/32 1 1 1 \
	pub-bobkey '[2001:db8::7]:5000' 172.16.0.4/32 1 300 400 \
	pub-carolkey 192.0.2.9:1 172.16.0.5/32 never 5 5 \
	pub-davekey '(none)' 172.16.0.6/32 1 5 5 \
	pub-erinkey 192.0.2.10:1 '(none)' 1000 5 5

check "one awk joins all peers of a tunnel in the daemon capture" '[ "$( awkCount MvpnActivityCapture.sh )" = "$oneActivity" ]'
check "one awk joins all peers of a tunnel in the transport capture" '[ "$( awkCount MvpnActivityTransportCapture.sh )" = "$oneTransport" ]'
check "one awk joins all peers of a tunnel in the torrent capture" '[ "$( awkCount MvpnTorrentDetectCapture.sh )" = "$oneTorrent" ]'

expectedRows="$( printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
	alice WireGuard IPv4 exit-one 192.0.2.7 100 200 \
	bob WireGuard IPv6 unknown 2001:db8::7 300 400 \
	alice AmneziaWG IPv4 exit-one 192.0.2.11 7 8 )"
check "the daemon capture names the active peers of both tunnels" '[ "$( joined MvpnActivityCapture.sh )" = "$expectedRows" ]'

for tunnelAddress in 172.16.0.2 172.16.0.3 172.16.0.4 172.16.0.5 172.16.0.6 10.2.0.2 ; do
	printf '%s\n' "10:00:00.000001 IP $tunnelAddress.5000 > 198.51.100.1.443: tcp 10"
done > "$checkRoot/join-packets"
printf '%s\n' '10:00:00.000001 IP6 fd00::2.5000 > 2001:db8::1.443: tcp 3' >> "$checkRoot/join-packets"
expectedRows="$( printf '%s\ttcp\t198.51.100.1\t443\t%s\n' alice 40 ; printf 'alice\ttcp\t2001:db8::1\t443\t6\n' ; printf '%s\ttcp\t198.51.100.1\t443\t20\n' bob carol dave
	printf 'CLIENT_TRAFFIC\t%s\trx\t%s\n' 'alice	AmneziaWG' 23 'alice	WireGuard' 23 'bob	AmneziaWG' 10 'bob	WireGuard' 10 'carol	AmneziaWG' 10 'carol	WireGuard' 10 'dave	AmneziaWG' 10 'dave	WireGuard' 10 )"
check "the transport capture names the packets of every tunnel address" '[ "$( joined MvpnActivityTransportCapture.sh )" = "$expectedRows" ]'

for tunnelAddress in 172.16.0.2 172.16.0.3 172.16.0.4 10.2.0.2 ; do
	printf '%s\n' "10:00:00.000001 IP $tunnelAddress.5000 > 198.51.100.1.6881: UDP, length 9" '	0x0000:  6669 6e64 5f6e 6f64 65'
done > "$checkRoot/join-packets"
expectedRows="$( printf "%s\tDHT_CONFIRMED\t%s\t$( hostname )\t%s key match\n" alice 10.2.0.2 AWG alice 172.16.0.2 WG bob 172.16.0.4 WG )"
check "the torrent capture names each login and how it was found" '[ "$( joined MvpnTorrentDetectCapture.sh )" = "$expectedRows" ]'

# the report: its rows, and one line in awk.log for each awk or grep it started
printf '%s\n' '#!/bin/sh' "echo >> \"$checkRoot/awk.log\"" "exec $( command -v grep ) \"\$@\"" > "$checkRoot/join-bin/grep"
chmod +x "$checkRoot/join-bin/grep"
# the rest are report options
hostsReport(){
	: > "$checkRoot/awk.log"
	MMDAPP="$appRoot" PATH="$checkRoot/join-bin:$PATH" bash -c 'set -e ; . "$1" ; shift ; MvpnActivityReportFormat "$@"' check "$appLib/MvpnActivityProbe.include" --activity "$checkRoot/agg.tsv" --format text --skip-connections --skip-traffic --skip-protocol "$@" 2>&1
}
printf '%s\t%s\t%s\t%s\n' AGG_DIRECTIONS alice 3 '192.0.2.1 192.0.9.9 198.51.100.1' > "$checkRoot/agg.tsv"
hostsReport > /dev/null
oneReport="$( grep -c '' "$checkRoot/awk.log" )"
printf '%s\t%s\t%s\t%s\n' \
	AGG_DIRECTIONS alice 3 '192.0.2.1 192.0.9.9 198.51.100.1' \
	AGG_DIRECTIONS bob 1 '2001:db8::1' \
	AGG_DIRECTIONS carol 4 '10.1.0.1 10.2.0.1 10.3.0.1 10.3.0.2' \
	AGG_DIRECTIONS dave 0 '' \
	AGG_CONNECTIONS alice 3 '' > "$checkRoot/agg.tsv"
check "the host ranking starts no awk or grep for each login" 'hostsReport > /dev/null && [ "$( grep -c "" "$checkRoot/awk.log" )" = "$oneReport" ]'
expectedRows="$( printf '%s\n' 'MOST HOSTS:' '' '- carol: 3 nets, 4 hosts' '- alice: 2 nets, 3 hosts' '- bob: 1 nets, 1 hosts' '- dave: 0 nets, 0 hosts' )"
check "the report ranks the logins by networks, then hosts" '[ "$( hostsReport )" = "$expectedRows" ]'

echo "$failCount failed"
[ "$failCount" = 0 ]
