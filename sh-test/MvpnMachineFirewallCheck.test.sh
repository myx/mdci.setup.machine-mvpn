#!/usr/bin/env bash
#
# The machine firewall script against the sorted ipfw calls in
# MvpnMachineFirewallCheck.rules.txt, its settings written by the real fragments.
# The stub folder stands before the PATH of the caller: a command that no stub
# names runs as the host has it.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
featureRoot="$( cd "$machineRoot/../setup.feature-mvpn" && pwd )"
[ -f "$machineRoot/host/install/machine-mvpn.0.host.txt" ] || { echo 'FAIL no host fragment to check' ; exit 1 ; }
[ -f "$machineRoot/data/mvpn-machine/ipfw.rules" ] || { echo 'FAIL no firewall script to check' ; exit 1 ; }
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineFirewallCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin" "$checkRoot/ports/security/strongswan"
for stubName in sysrc service make myx.common ; do
	printf '%s\n' '#!/bin/sh' "echo \"$stubName \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/$stubName"
done
printf '%s\n' '#!/bin/sh' "echo \"pkg \$*\" >> \"$checkRoot/calls.log\"" '[ "$1" != query ] || echo 1' > "$checkRoot/bin/pkg"
printf '%s\n' '#!/bin/sh' 'case "$3" in (10.1.0.0/16) echo 10.1.255.254 ;; (10.2.0.0/16) echo 10.2.255.254 ;; (*) exit 1 ;; esac' > "$checkRoot/bin/ipcalc"
printf '%s\n' '#!/bin/sh' 'echo "ipfw $*"' > "$checkRoot/bin/ipfw"
printf '%s\n' '#!/bin/sh' 'echo node.example.test' > "$checkRoot/bin/hostname"
# the command of the feature that fills the mesh table. jq is the host's own
[ ! -f "$featureRoot/data/os-commands/mvpn-mesh-table" ] || sed -e "s|/usr/local/etc/|$checkRoot/etc/|g" -e "s|^PATH=|PATH=$checkRoot/bin:|" "$featureRoot/data/os-commands/mvpn-mesh-table" > "$checkRoot/bin/mvpn-mesh-table"
chmod +x "$checkRoot/bin"/*
failCount=0

check() {
	if eval "$2" ; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		failCount=$(( failCount + 1 ))
	fi
}

runFragment() {
	local fragmentFile="$1" ; shift
	: > "$checkRoot/calls.log"
	{
		echo "( set -e ; eval \"\$( cat << 'BLK_CHECK'"
		sed -e "s|/usr/local/etc/|$checkRoot/etc/|g" -e "s|/usr/ports/|$checkRoot/ports/|g" "$fragmentFile"
		echo
		echo 'BLK_CHECK'
		echo ')" )'
	} | env -i PATH="$checkRoot/bin:$PATH" "$@" bash > "$checkRoot/run.out" 2>&1
}

# a host is installed by the feature fragments, then by the host fragment of the machine: $1 $2 $3 switch IKEv2, WireGuard and AmneziaWG
installHost() {
	rm -rf "$checkRoot/etc" "$checkRoot/files"
	mkdir -p "$checkRoot/etc/swanctl" "$checkRoot/etc/strongswan.d/charon" "$checkRoot/etc/ipfw.d" "$checkRoot/files"
	cp -R "$featureRoot/data/mvpn-swanctl" "$machineRoot/data/mvpn-machine" "$checkRoot/files/"
	local fragmentFile
	for fragmentFile in "$featureRoot"/host/install/feature-mvpn.1.*.txt "$machineRoot/host/install/machine-mvpn.0.host.txt" ; do
		runFragment "$fragmentFile" MDCI_FILES_PATH="$checkRoot/files" MVPN_IKEV2="$1" MVPN_WIREGUARD="$2" MVPN_AMNEZIAWG="$3" \
			MVPN_NAME=vpn.example.test MVPN_IPV4=192.0.2.1 MVPN_IPV6=2001:db8::1 MVPN_RADIUS_ADDRESS=127.0.0.1 MVPN_RADIUS_SECRET=one \
			MVPN_POOL_IPV4_IKE=10.0.0.0/16 MVPN_POOL_IPV6_IKE=fd00::/80 \
			MVPN_WIREGUARD_PKEY=wg-key MVPN_WIREGUARD_PORT=40127 MVPN_POOL_IPV4_WIREGUARD=10.1.0.0/16 MVPN_POOL_IPV6_WIREGUARD=fd00:1::/80 \
			MVPN_AMNEZIAWG_PKEY=awg-key MVPN_AMNEZIAWG_PORT=40128 MVPN_POOL_IPV4_AMNEZIAWG=10.2.0.0/16 MVPN_POOL_IPV6_AMNEZIAWG=fd00:2::/80 \
			MVPN_AMNEZIAWG_JC=7 MVPN_AMNEZIAWG_JMIN=50 MVPN_AMNEZIAWG_JMAX=1000 MVPN_AMNEZIAWG_S1=86 MVPN_AMNEZIAWG_S2=574 MVPN_AMNEZIAWG_H1=11 MVPN_AMNEZIAWG_H2=22 MVPN_AMNEZIAWG_H3=33 MVPN_AMNEZIAWG_H4=44 \
			MVPN_SSH_PORT=2222 MVPN_WAN_INTERFACE=wan "MVPN_AMNEZIAWG_TRANSIT_POOLS=$4" \
			|| return 1
	done
	# the FreeBSD floor is what places the rule files of every project on a host
	local ruleFile
	for ruleFile in "$featureRoot"/data/ipfw.d/ipfw-mvpn-*.sh "$machineRoot"/data/ipfw.d/ipfw-mvpn-*.sh ; do
		[ ! -f "$ruleFile" ] || sed "s|/usr/local/etc/|$checkRoot/etc/|g" "$ruleFile" > "$checkRoot/etc/ipfw.d/${ruleFile##*/}"
	done
	sed -e "s|/usr/local/etc/|$checkRoot/etc/|g" -e "s|/usr/local/sbin/|$checkRoot/bin/|g" -e 's|/sbin/ipfw|ipfw|g' "$checkRoot/etc/ipfw.rules" > "$checkRoot/rules.sh"
	PATH="$checkRoot/bin:$PATH" sh "$checkRoot/rules.sh" > "$checkRoot/rules.out" 2>&1
}

ruleNumbers() {
	sed -n 's/^ipfw -q add \([0-9]*\) .*$/\1/p' "$checkRoot/rules.out" | sort -n | tr '\n' ' '
}

check "a machine with every protocol on installs" 'installHost yes yes yes "10.8.0.0/16 10.9.0.0/16"'
check "its firewall gives ipfw the calls the server always gave" 'sort "$checkRoot/rules.out" | cmp -s - "$machineRoot/sh-test/MvpnMachineFirewallCheck.rules.txt"'
check "the flush is the first call and the last rule added is 901" '[ "$( sed -n 1p "$checkRoot/rules.out" )" = "ipfw -q -f flush" ] && [ "$( tail -1 "$checkRoot/rules.out" )" = "ipfw -q add 901 allow ip from any to any" ]'
check "the host fragment sets the firewall script and installs it closed to others" 'grep -q -x "sysrc firewall_script=$checkRoot/etc/ipfw.rules" "$checkRoot/calls.log" && [ "$( ls -l "$checkRoot/etc/ipfw.rules" | cut -c1-10 )" = "-rwxr-x---" ]'

# the IKE rule file jumps from 230 to 232 for the drop of the router script: here that jump passes over no rule
check "its firewall has no rule between the IKE jump and the port denies" 'case " $( ruleNumbers )" in (*" 230 250 "*) ;; (*) false ;; esac'

check "a machine with WireGuard alone installs" 'installHost no yes no ""'
check "its firewall has no IKE, AmneziaWG or transit row" '[ "$( ruleNumbers )" = "100 110 120 121 122 123 201 202 203 204 205 210 211 212 213 214 215 250 251 270 300 311 349 349 349 349 350 360 400 401 500 501 502 503 506 600 601 602 702 900 901 " ]'
check "a machine with IKEv2 alone installs" 'installHost yes no no ""'
check "its firewall has the IKE rows and no tunnel row" '[ "$( ruleNumbers )" = "100 110 120 121 122 123 201 202 203 204 205 210 211 212 213 214 215 230 250 251 270 300 310 349 349 349 349 350 360 400 401 500 501 502 503 504 505 600 601 602 701 900 901 " ]'
# a login with an exit node reaches a direct network from this node: its packets pass over the two forwards, to NAT
check "ahead of the forwards to an exit node, what goes to a direct network passes over them" '[ "$( grep -F mvpnDirect "$checkRoot/rules.out" )" = "ipfw -q table mvpnDirect create type addr
ipfw -q add 349 skipto 400 ip4 from table(swan4) to table(mvpnDirect) out
ipfw -q add 349 skipto 400 ip6 from table(swan6) to table(mvpnDirect) out" ]'

# a host that applied a mesh list and holds one listed network, its firewall started again
mkdir -p "$checkRoot/etc/mvpn/mesh"
printf '%s\n' '{"mesh":{"name":"fx","network4":"10.255.0.0/24","network6":"fc10::/64"},"tinc":{"node.example.test":{"subnet":"10.20.0.0/24","subnet6":""},"other.example.test":{"subnet":"10.30.0.0/24","subnet6":""}},"clients":{}}' > "$checkRoot/etc/mvpn/mesh/fx.json"
printf '%s\n' 'mvpnDirect 198.51.100.0/24' > "$checkRoot/etc/mvpn/limits.rows"
PATH="$checkRoot/bin:$PATH" sh "$checkRoot/rules.sh" > "$checkRoot/rules.out" 2>&1
check "a listed network is in the table that passes over the forwards" 'grep -q -x "ipfw -q table mvpnDirect add 198.51.100.0/24" "$checkRoot/rules.out"'
check "the mesh network and the own subnet of this node are not forwarded" '[ "$( sed -n "s/^ipfw -q table mvpnMesh add //p" "$checkRoot/rules.out" | tr "\n" " " )" = "10.255.0.0/24 fc10::/64 10.20.0.0/24 " ] && [ "$( grep -c "^ipfw -q add 349 skipto 400 ip. from table(swan.) to table(mvpnMesh) out$" "$checkRoot/rules.out" )" = 2 ]'
check "every other destination is forwarded, the subnet of another node among them" '! grep -q "10\.30\." "$checkRoot/rules.out" && [ "$( sed -n "s/^ipfw -q add \(3[456][0-9]\) \([a-z]*\) .*$/\1 \2/p" "$checkRoot/rules.out" | tr "\n" " " )" = "349 skipto 349 skipto 349 skipto 349 skipto 350 fwd 360 fwd " ] && grep -q -x "ipfw -q add 350 fwd tablearg ip4 from table(swan4) to any out" "$checkRoot/rules.out"'

for inputName in MVPN_NAME MVPN_SSH_PORT MVPN_WAN_INTERFACE ; do
	check "the host fragment without $inputName stops and names it" '! runFragment "$machineRoot/host/install/machine-mvpn.0.host.txt" MDCI_FILES_PATH="$checkRoot/files" $( printf "%s\n" MVPN_NAME=vpn.example.test MVPN_SSH_PORT=2222 MVPN_WAN_INTERFACE=wan | grep -v "^$inputName=" ) && grep -q "ERROR: $inputName is not set" "$checkRoot/run.out" && [ ! -s "$checkRoot/calls.log" ]'
done

check "the machine requires the feature and runs the host fragment" 'grep -q "^	standard/setup.feature-mvpn " "$machineRoot/project.inf" && grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.0.host.txt" "$machineRoot/project.inf"'
check "the machine stages and places its files" 'grep -q -F "image-prepare:sync-source-files:.:data/mvpn-machine:mvpn-machine" "$machineRoot/project.inf" && grep -q -F "image-install:deploy-sync-files:mvpn-machine:/usr/local/mdci-files/mvpn-machine" "$machineRoot/project.inf"'
check "the machine gives the uplink name a default and the ssh port none" 'grep -q -F "image-install:context-variable:MVPN_WAN_INTERFACE:define:wan" "$machineRoot/project.inf" && ! grep -q "context-variable:MVPN_SSH_PORT:" "$machineRoot/project.inf"'

echo "$failCount failed"
[ "$failCount" = 0 ]
