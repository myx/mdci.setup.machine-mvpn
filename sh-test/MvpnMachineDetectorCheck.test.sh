#!/usr/bin/env bash
#
# The detector fragment places the suricata rules and settings, keeps the
# threshold file clean of the rows a running detector added, writes the two
# files the detector daemon reads, and marks the detector installed for its
# firewall rule file. Suricata watches the pool of each protocol that is on,
# and the rule file copies only those pools to it. The fragment runs with
# /usr/local/etc and /var moved into the check folder and the host commands
# replaced by stubs that log their call.
# The stub folder stands before the PATH of the caller: a command of the
# fragment that no stub names runs as the host has it. kill is one, and the
# process id the check gives it is above any the host uses.

set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
[ -f "$machineRoot/host/install/machine-mvpn.3.detector.txt" ] || { echo 'FAIL no detector fragment to check' ; exit 1 ; }
[ -f "$machineRoot/data/ipfw.d/ipfw-mvpn-detector.sh" ] || { echo 'FAIL no detector firewall rule file to check' ; exit 1 ; }
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineDetectorCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin" "$checkRoot/var/run"
# ipfw is among them: asked what is loaded it prints nothing, as a host with no detector rule yet
for stubName in sysrc service myx.common ifconfig kldload sysctl timeout pkill daemon ipfw ; do
	printf '%s\n' '#!/bin/sh' "echo \"$stubName \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/$stubName"
done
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

# a host as the earlier fragments leave it: the settings of the machine and of the protocols named in $1
newHost() {
	rm -rf "$checkRoot/etc"
	mkdir -p "$checkRoot/etc/mvpn" "$checkRoot/etc/suricata"
	printf '%s\n' 'mvpnWanInterface=wan' > "$checkRoot/etc/mvpn/machine.conf"
	case " $1 " in (*" ike "*) printf '%s\n' 'mvpnIkePoolIpv4=10.0.0.0/16' > "$checkRoot/etc/mvpn/ike.conf" ;; esac
	case " $1 " in (*" wireguard "*) printf '%s\n' 'mvpnWireguardPoolIpv4=10.1.0.0/16' > "$checkRoot/etc/mvpn/wireguard.conf" ;; esac
	case " $1 " in (*" amneziawg "*) printf '%s\n' 'mvpnAmneziawgPoolIpv4=10.2.0.0/16' > "$checkRoot/etc/mvpn/amneziawg.conf" ;; esac
}

runDetector() {
	: > "$checkRoot/calls.log"
	{
		echo "( set -e ; eval \"\$( cat << 'BLK_CHECK'"
		sed -e "s|/usr/local/etc/|$checkRoot/etc/|g" -e "s|/var/|$checkRoot/var/|g" "$machineRoot/host/install/machine-mvpn.3.detector.txt"
		echo
		echo 'BLK_CHECK'
		echo ')" )'
	} | env -i PATH="$checkRoot/bin:$PATH" MDCI_FILES_PATH="$machineRoot/data" "$@" bash > "$checkRoot/run.out" 2>&1
}

runRules() {
	sed "s|/usr/local/etc/|$checkRoot/etc/|g" "$machineRoot/data/ipfw.d/ipfw-mvpn-detector.sh" > "$checkRoot/rules.sh"
	( fwcmd="echo ipfw -q" ; . "$checkRoot/etc/mvpn/machine.conf" ; . "$checkRoot/rules.sh" ) > "$checkRoot/rules.out" 2>&1
}

allWords="MVPN_IKEV2=yes MVPN_IKEV1=no MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=yes MVPN_POOL_IPV4_IKE=10.0.0.0/16 MVPN_POOL_IPV4_WIREGUARD=10.1.0.0/16 MVPN_POOL_IPV4_AMNEZIAWG=10.2.0.0/16"

newHost "ike wireguard amneziawg"
check "before the detector is installed its rule file adds no rule" 'runRules && [ ! -s "$checkRoot/rules.out" ]'
printf '%s\n' 'keep this row' 'suppress gen_id 1, sig_id 9003, track by_src, ip 10.1.0.2' 'event_filter gen_id 1, sig_id 9004, type limit, track by_src, count 1, seconds 60' > "$checkRoot/etc/suricata/threshold.conf"
printf '%s\n' '99999999' > "$checkRoot/var/run/bt_block_daemon.pid"
check "a machine with every protocol on installs the detector" 'runDetector $allWords MVPN_DETECTOR_SLACK_TOKEN=slack-token MVPN_DETECTOR_SLACK_CHANNEL=C0TEST'
check "the rules are placed as the package holds them" 'cmp -s "$machineRoot/data/mvpn-machine/bt.rules" "$checkRoot/etc/suricata/rules/bt.rules"'
check "the settings watch the three pools and keep the suricata variable" 'grep -q -x "    HOME_NET: \"\[10.0.0.0/16, 10.1.0.0/16, 10.2.0.0/16\]\"" "$checkRoot/etc/suricata/suricata.yaml" && grep -q -x "    EXTERNAL_NET: \"!\$HOME_NET\"" "$checkRoot/etc/suricata/suricata.yaml" && ! grep -q "@MVPN_" "$checkRoot/etc/suricata/suricata.yaml"'
check "the threshold file loses the suppress rows and old limits, keeps other rows, and has one limit a rule" '[ "$( cat "$checkRoot/etc/suricata/threshold.conf" )" = "keep this row
event_filter gen_id 1, sig_id 9003, type limit, track by_src, count 1, seconds 300
event_filter gen_id 1, sig_id 9004, type limit, track by_src, count 1, seconds 300
event_filter gen_id 1, sig_id 9005, type limit, track by_src, count 1, seconds 300
event_filter gen_id 1, sig_id 9006, type limit, track by_src, count 1, seconds 300" ]'
check "the daemon reads the Slack settings and the tunnel pools from files closed to others" '[ "$( cat "$checkRoot/etc/bt-block/slack.env" )" = "BT_SLACK_TOKEN=\"slack-token\"
BT_SLACK_CHANNEL=\"C0TEST\"" ] && [ "$( cat "$checkRoot/etc/bt-block/pools.conf" )" = "WG_POOL=\"10.1.0.0/16\"
AWG_POOL=\"10.2.0.0/16\"" ] && [ "$( ls -l "$checkRoot/etc/bt-block/slack.env" "$checkRoot/etc/bt-block/pools.conf" | cut -c1-10 | tr "\n" " " )" = "-rw------- -rw------- " ]'
check "no scratch file is left beside the files it wrote" '[ "$( ls -A "$checkRoot/etc/suricata" | tr "\n" " " )" = "rules suricata.yaml threshold.conf " ]'
check "the divert module, the tunnel filter setting and the two services are set" 'grep -q -x "myx.common lib/setLoaderConf ipdivert_load \"yes\"" "$checkRoot/calls.log" && grep -q -x "myx.common lib/setSysctlConf net.inet.ipsec.filtertunnel 1" "$checkRoot/calls.log" && grep -q -x "sysrc suricata_enable=YES" "$checkRoot/calls.log" && grep -q -x "sysrc bt_block_daemon_enable=YES" "$checkRoot/calls.log"'
check "a firewall that has no detector rule loaded is restarted, after the detector is marked installed" 'grep -q -x "service ipfw restart" "$checkRoot/calls.log" && [ -s "$checkRoot/etc/mvpn/detector.conf" ]'
check "the daemon that ran is ended, its event file emptied, and a new one started" '[ ! -e "$checkRoot/var/run/bt_block_daemon.pid" ] && [ -f "$checkRoot/var/log/suricata/eve.json" ] && [ ! -s "$checkRoot/var/log/suricata/eve.json" ] && grep -q "^daemon -P $checkRoot/var/run/bt_block_daemon.pid -t bt_block_daemon " "$checkRoot/calls.log"'
check "the rule file copies the three pools to suricata, as the server always did" 'runRules && [ "$( sort "$checkRoot/rules.out" )" = "ipfw -q add 91 tee 4700 ip from 10.0.0.0/16 to any in recv enc0
ipfw -q add 92 tee 4700 ip from 10.1.0.0/16 to any in recv wg0
ipfw -q add 93 tee 4700 ip from 10.2.0.0/16 to any in recv awg0
ipfw -q add 94 tee 4700 ip from 10.0.0.0/16 to any in recv wan
ipfw -q add 95 deny ip from 10.0.0.0/16 to any diverted-loopback
ipfw -q add 96 deny ip from 10.1.0.0/16 to any diverted-loopback
ipfw -q add 97 deny ip from 10.2.0.0/16 to any diverted-loopback
ipfw -q add 99 count ip from any to any via enc0" ]'

newHost "ike wireguard"
check "a machine with AmneziaWG off and no Slack settings installs the detector" 'runDetector $( printf "%s\n" $allWords | grep -v "AMNEZIAWG" ) MVPN_AMNEZIAWG=no'
check "the settings watch two pools, and the daemon gets an empty AmneziaWG pool and no token" 'grep -q -x "    HOME_NET: \"\[10.0.0.0/16, 10.1.0.0/16\]\"" "$checkRoot/etc/suricata/suricata.yaml" && [ "$( cat "$checkRoot/etc/bt-block/pools.conf" )" = "WG_POOL=\"10.1.0.0/16\"
AWG_POOL=\"\"" ] && [ "$( sed -n 1p "$checkRoot/etc/bt-block/slack.env" )" = "BT_SLACK_TOKEN=\"\"" ]'
check "the rule file has no AmneziaWG row" 'runRules && [ "$( sed -n "s/^ipfw -q add \([0-9]*\) .*$/\1/p" "$checkRoot/rules.out" | sort -n | tr "\n" " " )" = "91 92 94 95 96 99 " ]'

for hostFile in os-commands/bt-block-daemon os-services-rc.d/bt_block_daemon ; do
	check "the host file $hostFile parses" 'sh -n "$machineRoot/data/$hostFile"'
done
check "the monit check of suricata is a file the monit feature places" 'grep -q "^check process suricata with pidfile /var/run/suricata.pid$" "$machineRoot/data/monit/monitrc-mvpn-detector.conf"'
check "the machine runs the detector fragment and installs suricata" 'grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.3.detector.txt" "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:OS_PACKAGES:insert:suricata" "$machineRoot/project.inf"'

echo "$failCount failed"
[ "$failCount" = 0 ]
