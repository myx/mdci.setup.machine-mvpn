#!/usr/bin/env bash
#
# The RADIUS fragment places the server files of the package as they are, fills
# the secret into clients.conf, closes that file to others, and stops loudly
# with no secret. It runs the way the deploy runs it, with /usr/local/etc moved
# into the check folder and the host commands replaced by stubs that log.
# The stub folder stands before the PATH of the caller: a command of the
# fragment that no stub names runs as the host has it.

set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
[ -f "$machineRoot/host/install/machine-mvpn.1.radius.txt" ] || { echo 'FAIL no RADIUS fragment to check' ; exit 1 ; }
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineRadiusCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin" "$checkRoot/etc/raddb/mods-enabled" "$checkRoot/etc/raddb/policy.d" "$checkRoot/etc/raddb/sites-available"
for stubName in sysrc chgrp ; do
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

runRadius() {
	: > "$checkRoot/calls.log"
	{
		echo "( set -e ; eval \"\$( cat << 'BLK_CHECK'"
		sed "s|/usr/local/etc/|$checkRoot/etc/|g" "$machineRoot/host/install/machine-mvpn.1.radius.txt"
		echo
		echo 'BLK_CHECK'
		echo ')" )'
	} | env -i PATH="$checkRoot/bin:$PATH" MDCI_FILES_PATH="$machineRoot/data" "$@" bash > "$checkRoot/run.out" 2>&1
}

check "with no secret the fragment stops, names it and writes nothing" '! runRadius && grep -q "ERROR: MVPN_RADIUS_SECRET is not set" "$checkRoot/run.out" && [ ! -s "$checkRoot/calls.log" ] && [ -z "$( find "$checkRoot/etc/raddb" -type f )" ]'

check "with a secret the fragment installs" 'runRadius "MVPN_RADIUS_SECRET=a|b&c\\d"'
for raddbFile in dictionary mods-enabled/swanmanager policy.d/deny-blocked sites-available/default ; do
	check "$raddbFile is placed as the package holds it" 'cmp -s "$machineRoot/data/mvpn-raddb/$raddbFile" "$checkRoot/etc/raddb/$raddbFile"'
done
check "nothing but the five files is placed" '[ "$( cd "$checkRoot/etc/raddb" && find . -type f | sort | tr "\n" " " )" = "./clients.conf ./dictionary ./mods-enabled/swanmanager ./policy.d/deny-blocked ./sites-available/default " ]'
check "clients.conf holds the secret as given and no placeholder" 'grep -q -x -F "    secret = a|b&c\\d" "$checkRoot/etc/raddb/clients.conf" && ! grep -q "@MVPN_" "$checkRoot/etc/raddb/clients.conf"'
check "clients.conf is closed to others and given to the server group" '[ "$( ls -l "$checkRoot/etc/raddb/clients.conf" | cut -c1-10 )" = "-rw-r-----" ] && grep -q -x "chgrp freeradius $checkRoot/etc/raddb/clients.conf" "$checkRoot/calls.log"'
check "the server is enabled" 'grep -q -x "sysrc radiusd_enable=YES" "$checkRoot/calls.log"'

check "the machine runs the RADIUS fragment and installs the server package" 'grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.1.radius.txt" "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:OS_PACKAGES:insert:freeradius3" "$machineRoot/project.inf"'
check "the machine stages and places the server files" 'grep -q -F "image-prepare:sync-source-files:.:data/mvpn-raddb:mvpn-raddb" "$machineRoot/project.inf" && grep -q -F "image-install:deploy-sync-files:mvpn-raddb:/usr/local/mdci-files/mvpn-raddb" "$machineRoot/project.inf"'

echo "$failCount failed"
[ "$failCount" = 0 ]
