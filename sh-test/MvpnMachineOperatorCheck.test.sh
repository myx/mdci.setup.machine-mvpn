#!/usr/bin/env bash
#
# The operator tooling, sh-scripts with its sh-lib and help, speaks of this
# service: no swan outside the names of its files and functions and strongSwan,
# and nothing of another organisation. No host and no project is read: a capture
# script runs with /usr/local/etc moved into the check folder and host commands
# as stubs.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
libRoot="$machineRoot/sh-lib"
helpText="$libRoot/help/Help.RemoteSwanTools.help.md"
toolFiles=( "$machineRoot"/sh-scripts/*.fn.sh "$libRoot"/*.sh "$libRoot"/*.include "$libRoot"/*.awk "$libRoot"/help/* )
[ -f "$helpText" ] && [ -f "$libRoot/SwanActivityProbe.include" ] || { echo 'FAIL no operator tooling to check' ; exit 1 ; }
failCount=0

check() {
	if eval "$2" ; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		failCount=$(( failCount + 1 ))
	fi
}

# the lines that hold the word once the names of files and functions, and of strongSwan, are taken out
swanLines="$( sed -E -e 's/strongSwan|swanctl//g' -e 's/_?(Remote)?Swan[A-Z][A-Za-z]*//g' -e 's/_swan[A-Z][A-Za-z]*//g' "${toolFiles[@]}" | grep -i -e swan || [ $? -eq 1 ] )"
check "no message, setting, path or help line says swan" '[ -z "$swanLines" ] || { printf "%s\n" "$swanLines" | sed -n 1,5p ; false ; }'
otherLines="$( grep -n -i -E 'ndm|ncz' "${toolFiles[@]}" || [ $? -eq 1 ] )"
check "nothing names another organisation, its routines or its hosts" '[ -z "$otherLines" ] || { printf "%s\n" "$otherLines" | sed -n 1,5p ; false ; }'

for toolFile in "$machineRoot"/sh-scripts/*.fn.sh "$libRoot"/*.sh "$libRoot"/*.include ; do
	check "${toolFile##*/} parses" 'bash -n "$toolFile"'
done

# $1 include, $2 function, the rest its arguments, with an empty task list
noTargets(){
	bash -c '. "$1" ; shift ; "$@"' check "$libRoot/$1" "${@:2}" 2>&1 || :
}
check "the activity probe with no target says it is a node of this service" '[ "$( noTargets SwanActivityProbe.include SwanActivityProbe "$libRoot" 45 false "" "" )" = "SwanActivityProbe: No mvpn-node targets selected." ]'
check "the runtime status with no target says the same" '[ "$( noTargets SwanActivityProbe.include SwanRuntimeStatus "$libRoot" 45 false "" )" = "SwanRuntimeStatus: No mvpn-node targets selected." ]'
check "the torrent detector with no target says the same" '[ "$( noTargets SwanTorrentDetect.include SwanTorrentDetect "$libRoot" 45 false "" )" = "SwanTorrentDetect: No mvpn-node targets selected." ]'

# the markers one script writes and the other cuts its answer by
sentMarkers="$( grep -h -o -E '###[A-Z]+_COMBINED_[A-Z_]+###' "$libRoot/SwanActivityCombinedCapture.sh" | sort -u )"
readMarkers="$( grep -h -o -E '###[A-Z]+_COMBINED_[A-Z_]+###' "$libRoot/SwanActivityProbe.include" | sort -u )"
check "the probe reads the markers the capture writes, under this service's name" '[ -n "$sentMarkers" ] && [ "$sentMarkers" = "$readMarkers" ] && case "$sentMarkers" in (*"###MVPN_COMBINED_"*) true ;; (*) false ;; esac'

check "the help selects the nodes by a keyword of the package" 'grep -q -F -e "--select-merged-keywords mvpn" "$helpText" && grep -q -E "^[[:space:]]+mvpn \\\\" "$machineRoot/project.inf"'
for stateName in activity-monitor torrent-monitor ; do
	check "the help names the $stateName folder the tool writes" 'grep -q -F ".local/temp/setup.machine-mvpn/$stateName" "$helpText" && grep -q -F ".local/temp/setup.machine-mvpn/$stateName" "$libRoot"/*.include'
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

# $1 capture script: the filter it gives the capture on wan
wanFilter(){
	: > "$checkRoot/calls.log"
	sed "s|/usr/local/etc/|$checkRoot/etc/|g" "$libRoot/$1" | PATH="$checkRoot/bin:$PATH" bash -s > "$checkRoot/run.out" 2>&1 || :
	sed -n 's/^.* -i wan (ip or ip6) and not //p' "$checkRoot/calls.log"
}
for captureName in SwanActivityTransportCapture.sh SwanActivityCombinedCapture.sh ; do
	rm -f -- "$checkRoot"/etc/mvpn/*.conf
	check "$captureName leaves out no port the host has not written" '[ "$( wanFilter "$captureName" )" = "(udp port 500 or udp port 4500 or proto 50 or port 655)" ]'
	printf '%s\n' mvpnName=vpn.example.test mvpnSshPort=2222 > "$checkRoot/etc/mvpn/machine.conf"
	printf '%s\n' mvpnWireguardPort=4322 mvpnWireguardPoolIpv4=10.1.0.0/17 > "$checkRoot/etc/mvpn/wireguard.conf"
	printf '%s\n' mvpnAmneziawgPort=4321 mvpnAmneziawgPoolIpv4=10.2.0.0/17 > "$checkRoot/etc/mvpn/amneziawg.conf"
	check "$captureName leaves out the ssh and tunnel ports the install wrote" '[ "$( wanFilter "$captureName" )" = "(udp port 500 or udp port 4500 or proto 50 or port 655 or tcp port 2222 or udp port 4322 or udp port 4321)" ]'
done
check "no text says the torrent monitor is keyed by tunnel IP" '! grep -q -i -E "keyed by tunnel IP|tunnel-IP rows|IPs confirmed|an IP (not )?seen" "$helpText" "$libRoot/SwanTorrentDetect.include"'

echo "$failCount failed"
[ "$failCount" = 0 ]
