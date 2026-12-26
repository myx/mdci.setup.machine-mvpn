#!/usr/bin/env bash
#
# Three small steps of the machine: the nginx front filled with the server
# name, the mesh switch MVPN_MESH that enables tincd and its monit check or
# takes both away, and the restart that runs after the host update. Each
# fragment runs with /usr/local/etc and /usr/local/sbin moved into the check
# folder and the host commands replaced by stubs that log their call.
# The stub folder stands before the PATH of the caller: a command of a
# fragment that no stub names runs as the host has it.

set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
for fragmentName in 2.nginx 3.mesh 4.restart ; do
	[ -f "$machineRoot/host/install/machine-mvpn.$fragmentName.txt" ] || { echo "FAIL no $fragmentName fragment to check" ; exit 1 ; }
done
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineServicesCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin" "$checkRoot/etc/nginx"
for stubName in sysrc swanctl swanmanager-upgrade ; do
	printf '%s\n' '#!/bin/sh' "echo \"$stubName \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/$stubName"
done
# service answers the question whether tincd is enabled from STUB_TINCD_ENABLED
printf '%s\n' '#!/bin/sh' "echo \"service \$*\" >> \"$checkRoot/calls.log\"" '[ "$1 $2" != "tincd enabled" ] || [ -n "${STUB_TINCD_ENABLED:-}" ]' > "$checkRoot/bin/service"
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
check "the nginx fragment with a server name installs" 'runFragment 2.nginx MVPN_NAME=vpn.example.test'
check "nginx.conf is the file of the package with the name filled in three places" 'sed "s|@MVPN_NAME@|vpn.example.test|g" "$machineRoot/data/mvpn-machine/nginx.conf" | cmp -s - "$checkRoot/etc/nginx/nginx.conf" && [ "$( grep -c "vpn.example.test" "$checkRoot/etc/nginx/nginx.conf" )" = 3 ] && ! grep -q "@MVPN_" "$checkRoot/etc/nginx/nginx.conf"'
check "it keeps the nginx variables and the application socket" 'grep -q -x "      proxy_set_header Host \$http_host;" "$checkRoot/etc/nginx/nginx.conf" && grep -q -x "    server unix:/tmp/swanmanager.uvicorn.sock;" "$checkRoot/etc/nginx/nginx.conf"'
check "nginx is enabled and no scratch file is left" 'grep -q -x "service nginx enable" "$checkRoot/calls.log" && [ "$( ls -A "$checkRoot/etc/nginx" )" = nginx.conf ]'

for badWord in "" YES true ; do
	check "the mesh fragment with MVPN_MESH=$badWord stops and names it" '! runFragment 3.mesh "MVPN_MESH=$badWord" && grep -q "ERROR: MVPN_MESH must be yes or no" "$checkRoot/run.out" && [ ! -s "$checkRoot/calls.log" ]'
done
check "the mesh fragment with yes enables tincd on the network swanmesh" 'runFragment 3.mesh MVPN_MESH=yes && [ "$( cat "$checkRoot/calls.log" )" = "sysrc tincd_cfg=swanmesh
sysrc tincd_enable=YES" ]'
check "and writes the monit check of tincd, closed to others" '[ "$( cat "$checkRoot/etc/monitrc-mvpn-mesh.conf" )" = "check process tincd
  with pidfile /var/run/tinc.swanmesh.pid
  start program = \"/usr/sbin/service tincd start\"
  stop program = \"/usr/sbin/service tincd stop\"" ] && [ "$( ls -l "$checkRoot/etc/monitrc-mvpn-mesh.conf" | cut -c1-10 )" = "-r--------" ]'
check "the mesh fragment with yes runs a second time over its own file" 'runFragment 3.mesh MVPN_MESH=yes'
check "the mesh fragment with no disables tincd and takes the monit check away" 'runFragment 3.mesh MVPN_MESH=no && [ "$( cat "$checkRoot/calls.log" )" = "sysrc tincd_cfg=swanmesh
sysrc tincd_enable=NO" ] && [ ! -e "$checkRoot/etc/monitrc-mvpn-mesh.conf" ]'

check "the restart with every protocol on ends well" 'runFragment 4.restart MVPN_IKEV2=yes MVPN_IKEV1=no MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=yes STUB_TINCD_ENABLED=yes'
check "RADIUS and tincd restart before the application, then strongSwan, nginx and the tunnels" '[ "$( cat "$checkRoot/calls.log" )" = "service radiusd restart
service tincd enabled
service tincd restart
swanmanager-upgrade 
service strongswan restart
swanctl --load-all
service nginx upgrade
service wireguard restart
service amnezia restart" ]'
check "the restart with IKE and AmneziaWG off and tincd disabled leaves those services alone" 'runFragment 4.restart MVPN_IKEV2=no MVPN_IKEV1=no MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=no && [ "$( cat "$checkRoot/calls.log" )" = "service radiusd restart
service tincd enabled
swanmanager-upgrade 
service nginx upgrade
service wireguard restart" ]'
printf '%s\n' '#!/bin/sh' "echo \"swanmanager-upgrade \$*\" >> \"$checkRoot/calls.log\"" 'exit 3' > "$checkRoot/bin/swanmanager-upgrade"
check "a failed application upgrade stops the restart" '! runFragment 4.restart MVPN_IKEV2=yes MVPN_IKEV1=no MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=no && ! grep -q "service nginx" "$checkRoot/calls.log"'

check "the machine runs the three fragments, the restart after the host update" 'grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.2.nginx.txt" "$machineRoot/project.inf" && grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.3.mesh.txt" "$machineRoot/project.inf" && grep -q -F "image-install:exec-update-after:host/install/machine-mvpn.4.restart.txt" "$machineRoot/project.inf"'
check "the machine installs nginx, rests on the tinc feature for the network swanmesh, and keeps the mesh off by default" 'grep -q -F "image-install:context-variable:OS_PACKAGES:insert:nginx" "$machineRoot/project.inf" && grep -q "^	standard/setup.feature-tincd " "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:TINCD_NETWORK_NAME:define:swanmesh" "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:MVPN_MESH:define:no" "$machineRoot/project.inf"'

echo "$failCount failed"
[ "$failCount" = 0 ]
