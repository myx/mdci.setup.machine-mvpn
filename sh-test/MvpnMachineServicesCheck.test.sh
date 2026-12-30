#!/usr/bin/env bash
#
# The nginx and restart fragments of the machine, run with /usr/local/etc and
# /usr/local/sbin moved into the check folder and host commands as stubs.
# The stub folder stands before the PATH of the caller: a command that no stub
# names runs as the host has it.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
for fragmentName in 2.nginx 4.restart ; do
	[ -f "$machineRoot/host/install/machine-mvpn.$fragmentName.txt" ] || { echo "FAIL no $fragmentName fragment to check" ; exit 1 ; }
done
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineServicesCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin" "$checkRoot/etc/nginx"
for stubName in sysrc swanctl vpnmanager-upgrade ; do
	printf '%s\n' '#!/bin/sh' "echo \"$stubName \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/$stubName"
done
printf '%s\n' '#!/bin/sh' "echo \"service \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/service"
# nginx takes a configuration, but one that admits the address 999.999
printf '%s\n' '#!/bin/sh' "echo \"nginx \$*\" >> \"$checkRoot/calls.log\"" '! grep -q -F "allow 999.999;" "$3"' > "$checkRoot/bin/nginx"
# a loaded firewall holds every rule, until a row takes the rules of the login limits away
printf '%s\n' '#!/bin/sh' "[ ! -f \"$checkRoot/no-limit-rules\" ] || exit 1" "[ ! -f \"$checkRoot/no-mesh-table\" ] || [ \"\$1 \$2 \$3\" != 'table mvpnMesh info' ] || exit 1" "[ ! -f \"$checkRoot/no-direct-rules\" ] || [ \"\$2\" != 349 ]" > "$checkRoot/bin/ipfw"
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
	local fragmentName="$1" ; shift
	: > "$checkRoot/calls.log"
	{
		echo "( set -e ; eval \"\$( cat << 'BLK_CHECK'"
		sed -e "s|/usr/local/etc/|$checkRoot/etc/|g" -e "s|/usr/local/sbin/|$checkRoot/bin/|g" "$machineRoot/host/install/machine-mvpn.$fragmentName.txt"
		echo
		echo 'BLK_CHECK'
		echo ')" )'
	} | env -i PATH="$checkRoot/bin:$PATH" MDCI_FILES_PATH="$machineRoot/data" "$@" bash > "$checkRoot/run.out" 2>&1
}

check "the nginx fragment with no server name stops and names it" '! runFragment 2.nginx && grep -q "ERROR: MVPN_NAME is not set" "$checkRoot/run.out" && [ ! -e "$checkRoot/etc/nginx/nginx.conf" ]'
check "with no portal address the nginx fragment stops and names it" '! runFragment 2.nginx MVPN_NAME=vpn.example.test && grep -q "ERROR: MVPN_PORTAL_ADDRESSES is not set" "$checkRoot/run.out" && [ ! -e "$checkRoot/etc/nginx/nginx.conf" ]'
check "a word that is no address stops the fragment, so it adds no rule of its own" '! runFragment 2.nginx MVPN_NAME=vpn.example.test "MVPN_PORTAL_ADDRESSES=203.0.113.7; allow all" && grep -q "ERROR: MVPN_PORTAL_ADDRESSES holds" "$checkRoot/run.out" && [ ! -e "$checkRoot/etc/nginx/nginx.conf" ]'
# the two words stand on two lines, as two projects that each ensure one address give them
check "the nginx fragment with a server name and two portal addresses installs" 'runFragment 2.nginx MVPN_NAME=vpn.example.test "MVPN_PORTAL_ADDRESSES=203.0.113.7"$'\''\n'\''"2001:db8::7"'
check "the manager admits the portal addresses and refuses every other" '[ "$( sed -n "/^    location \/ {\$/,/proxy_pass/p" "$checkRoot/etc/nginx/nginx.conf" | grep -o -E "(allow|deny) [^;]*;" )" = "allow 203.0.113.7;"$'\''\n'\''"allow 2001:db8::7;"$'\''\n'\''"deny all;" ]'
check "the server has no other location and no other rule of access" '[ "$( grep -c "location " "$checkRoot/etc/nginx/nginx.conf" )" = 1 ] && [ "$( grep -o -E "(allow|deny) [^;]*;" "$checkRoot/etc/nginx/nginx.conf" | grep -c . )" = 3 ]'
check "nginx.conf is the file of the package with the name filled in three places" 'sed -e "s|@MVPN_NAME@|vpn.example.test|g" -e "s|@MVPN_PORTAL_ALLOW@|allow 203.0.113.7; allow 2001:db8::7;|" "$machineRoot/data/mvpn-machine/nginx.conf" | cmp -s - "$checkRoot/etc/nginx/nginx.conf" && [ "$( grep -c "vpn.example.test" "$checkRoot/etc/nginx/nginx.conf" )" = 3 ] && ! grep -q "@MVPN_" "$checkRoot/etc/nginx/nginx.conf"'
check "nginx tests the new configuration before it replaces nginx.conf" 'grep -q -E "^nginx -t -c $checkRoot/etc/nginx/nginx\.conf\.[A-Za-z0-9]+$" "$checkRoot/calls.log"'
installedText="$( cat "$checkRoot/etc/nginx/nginx.conf" )"
check "a configuration nginx refuses stops the fragment, and the working one stays" '! runFragment 2.nginx MVPN_NAME=vpn.example.test MVPN_PORTAL_ADDRESSES=999.999 && grep -q "ERROR: nginx refuses" "$checkRoot/run.out" && [ "$( cat "$checkRoot/etc/nginx/nginx.conf" )" = "$installedText" ] && [ "$( ls -A "$checkRoot/etc/nginx" )" = nginx.conf ] && ! grep -q "service nginx" "$checkRoot/calls.log"'
check "the fragment installs again after a refused one" 'runFragment 2.nginx MVPN_NAME=vpn.example.test "MVPN_PORTAL_ADDRESSES=203.0.113.7 2001:db8::7"'
check "it keeps the nginx variables and the application socket" 'grep -q -x "      proxy_set_header Host \$http_host;" "$checkRoot/etc/nginx/nginx.conf" && grep -q -x "    server unix:/tmp/vpnmanager.uvicorn.sock;" "$checkRoot/etc/nginx/nginx.conf"'
check "nginx is enabled and no scratch file is left" 'grep -q -x "service nginx enable" "$checkRoot/calls.log" && [ "$( ls -A "$checkRoot/etc/nginx" )" = nginx.conf ]'

check "the restart with every protocol on ends well" 'runFragment 4.restart MVPN_IKEV2=yes MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=yes'
check "RADIUS restarts before the application, then strongSwan, nginx and the tunnels, and tinc is left to the mesh" '[ "$( < "$checkRoot/calls.log" )" = "service radiusd restart
vpnmanager-upgrade 
service strongswan restart
swanctl --load-all
service nginx upgrade
service wireguard restart
service amnezia restart" ]'
check "the restart with IKE and AmneziaWG off leaves those services alone" 'runFragment 4.restart MVPN_IKEV2=no MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=no && [ "$( < "$checkRoot/calls.log" )" = "service radiusd restart
vpnmanager-upgrade 
service nginx upgrade
service wireguard restart" ]'
check "a leftover MVPN_IKEV1=yes restarts no strongSwan" 'runFragment 4.restart MVPN_IKEV2=no MVPN_IKEV1=yes MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=no && ! grep -q -E "strongswan|swanctl" "$checkRoot/calls.log"'
check "a running firewall without the rules of the login limits is loaded again, before the application starts" ': > "$checkRoot/no-limit-rules" && runFragment 4.restart MVPN_IKEV2=no MVPN_WIREGUARD=no MVPN_AMNEZIAWG=no && [ "$( sed -n 2,3p "$checkRoot/calls.log" )" = "service ipfw restart
vpnmanager-upgrade " ]'
rm -f "$checkRoot/no-limit-rules"
: > "$checkRoot/no-direct-rules"
check "a running firewall without the rule of the direct networks is loaded again" 'runFragment 4.restart MVPN_IKEV2=no MVPN_WIREGUARD=no MVPN_AMNEZIAWG=no && grep -q -x "service ipfw restart" "$checkRoot/calls.log"'
rm -f "$checkRoot/no-direct-rules"
: > "$checkRoot/no-mesh-table"
check "a running firewall with rule 349 and no mesh table is loaded again" 'runFragment 4.restart MVPN_IKEV2=no MVPN_WIREGUARD=no MVPN_AMNEZIAWG=no && grep -q -x "service ipfw restart" "$checkRoot/calls.log"'
rm -f "$checkRoot/no-mesh-table"
check "a running firewall with both stands" 'runFragment 4.restart MVPN_IKEV2=no MVPN_WIREGUARD=no MVPN_AMNEZIAWG=no && ! grep -q "service ipfw restart" "$checkRoot/calls.log"'
printf '%s\n' '#!/bin/sh' "echo \"vpnmanager-upgrade \$*\" >> \"$checkRoot/calls.log\"" 'exit 3' > "$checkRoot/bin/vpnmanager-upgrade"
check "a failed application upgrade stops the restart" '! runFragment 4.restart MVPN_IKEV2=yes MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=no && ! grep -q "service nginx" "$checkRoot/calls.log"'

check "the machine runs both fragments, the restart after the host update" 'grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.2.nginx.txt" "$machineRoot/project.inf" && grep -q -F "image-install:exec-update-after:host/install/machine-mvpn.4.restart.txt" "$machineRoot/project.inf"'
check "the machine installs nginx" 'grep -q -F "image-install:context-variable:OS_PACKAGES:insert:nginx" "$machineRoot/project.inf"'
check "every program a capture script looks for is a declared package or a protocol fragment installs it" '( toolNames="$( sed -n "s/^.*command -v \([a-z0-9_-]*\).*$/\1/p" "$machineRoot"/sh-lib/Mvpn*Capture.sh | sort -u )" ; [ -n "$toolNames" ] || exit 1 ; for toolName in $toolNames ; do case "$toolName" in (perl) grep -q -F "image-install:context-variable:OS_PACKAGES:insert:perl5 " "$machineRoot/project.inf" ;; (wg) grep -q "^pkg install .*wireguard-tools" "$machineRoot"/../setup.feature-mvpn/host/install/feature-mvpn.1.wireguard.txt ;; (awg) grep -q "^pkg install .*amnezia-tools" "$machineRoot"/../setup.feature-mvpn/host/install/feature-mvpn.1.amneziawg.txt ;; (swanctl) grep -q "cd /usr/ports/security/strongswan" "$machineRoot"/../setup.feature-mvpn/host/install/feature-mvpn.1.ike.txt ;; (*) false ;; esac || { echo "not declared: $toolName" ; exit 1 ; } ; done )'
check "the machine holds no tinc step of its own" '! grep -q -i -E "tincd|MVPN_MESH|machine-mvpn\.3\.mesh" "$machineRoot/project.inf" "$machineRoot/host/install/machine-mvpn.4.restart.txt"'

echo "$failCount failed"
[ "$failCount" = 0 ]
