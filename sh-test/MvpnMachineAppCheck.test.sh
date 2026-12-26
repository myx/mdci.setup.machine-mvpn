#!/usr/bin/env bash
#
# The application fragment makes the service user mvpn, writes the service
# environment whole with the names the application reads, the token secret and
# the protocols that are on, and gives the service group the tunnel confs.
# It stops loudly with no token secret, and where IKE or WireGuard is off, since
# the application has a switch for AmneziaWG only. The host files the floor
# places are checked as files. The fragment runs with /usr/local/etc moved into
# the check folder and the host commands replaced by stubs that log, so the
# paths in the environment it writes start at the check folder.
# The stub folder stands before the PATH of the caller: a command of the
# fragment that no stub names runs as the host has it.

set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
[ -f "$machineRoot/host/install/machine-mvpn.2.app.txt" ] || { echo 'FAIL no application fragment to check' ; exit 1 ; }
"${MVPN_APP_PYTHON:-python3}" -c 'import dotenv' 2> /dev/null || { echo 'FAIL no Python with the packages of the application: name one in MVPN_APP_PYTHON' ; exit 1 ; }
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineAppCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin"
for stubName in sysrc myx.common chgrp ; do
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

# a host as the feature leaves it: the two tunnel confs, closed to others
newHost() {
	rm -rf "$checkRoot/etc"
	mkdir -p "$checkRoot/etc/raddb" "$checkRoot/etc/wireguard" "$checkRoot/etc/amnezia"
	: > "$checkRoot/etc/raddb/users"
	printf '%s\n' '[Interface]' 'Address = 10.1.255.254/16, fd00:1::/80' 'PrivateKey = wg-key' 'ListenPort = 40127' 'Table = off' > "$checkRoot/etc/wireguard/wg0.conf"
	printf '%s\n' '[Interface]' 'PrivateKey = awg-key' 'ListenPort = 40128' > "$checkRoot/etc/amnezia/awg0.conf"
	chmod 700 "$checkRoot/etc/wireguard" "$checkRoot/etc/amnezia"
	chmod 600 "$checkRoot/etc/wireguard/wg0.conf" "$checkRoot/etc/amnezia/awg0.conf"
}

runApp() {
	: > "$checkRoot/calls.log"
	{
		echo "( set -e ; eval \"\$( cat << 'BLK_CHECK'"
		sed "s|/usr/local/etc/|$checkRoot/etc/|g" "$machineRoot/host/install/machine-mvpn.2.app.txt"
		echo
		echo 'BLK_CHECK'
		echo ')" )'
	} | env -i PATH="$checkRoot/bin:$PATH" "$@" bash > "$checkRoot/run.out" 2>&1
}

# the service environment has two readers: rc sources it as shell for the service, and the commands of the application read it with dotenv
shellReads() {
	env -i sh -c '. "$1" ; env' sh "$checkRoot/etc/swanmanager/.env" | grep '^SWANMANAGER_' | LC_ALL=C sort
}

appReads() {
	"${MVPN_APP_PYTHON:-python3}" -c 'import dotenv, sys ; print("\n".join(sorted(readName + "=" + readValue for readName, readValue in dotenv.dotenv_values(sys.argv[1]).items())))' "$checkRoot/etc/swanmanager/.env"
}

appWords="MVPN_NAME=vpn.example.test MVPN_JWT_SECRET=token-secret MVPN_IKEV2=yes MVPN_IKEV1=no MVPN_WIREGUARD=yes MVPN_SSTP=no MVPN_POOL_IPV4_IKE=10.0.0.0/16 MVPN_POOL_IPV6_IKE=fd00::/80 MVPN_WIREGUARD_PORT=40127 MVPN_POOL_IPV4_WIREGUARD=10.1.0.0/16 MVPN_POOL_IPV6_WIREGUARD=fd00:1::/80"
amneziawgWords="MVPN_AMNEZIAWG_PORT=40128 MVPN_POOL_IPV4_AMNEZIAWG=10.2.0.0/16 MVPN_POOL_IPV6_AMNEZIAWG=fd00:2::/80 MVPN_AMNEZIAWG_JC=7 MVPN_AMNEZIAWG_JMIN=50 MVPN_AMNEZIAWG_JMAX=1000 MVPN_AMNEZIAWG_S1=86 MVPN_AMNEZIAWG_S2=574 MVPN_AMNEZIAWG_H1=11 MVPN_AMNEZIAWG_H2=22 MVPN_AMNEZIAWG_H3=33 MVPN_AMNEZIAWG_H4=44"

newHost
check "with no token secret the fragment stops, names it and does nothing" '! runApp $( printf "%s\n" $appWords | grep -v "^MVPN_JWT_SECRET=" ) MVPN_AMNEZIAWG=no && grep -q "ERROR: MVPN_JWT_SECRET is not set" "$checkRoot/run.out" && [ ! -s "$checkRoot/calls.log" ] && [ ! -e "$checkRoot/etc/swanmanager" ]'
check "with WireGuard off the fragment stops and says what the application needs" '! runApp $( printf "%s\n" $appWords | grep -v "^MVPN_WIREGUARD=" ) MVPN_WIREGUARD=no MVPN_AMNEZIAWG=no && grep -q "ERROR: the application needs MVPN_WIREGUARD and one of MVPN_IKEV2 and MVPN_IKEV1 set to yes" "$checkRoot/run.out" && [ ! -s "$checkRoot/calls.log" ]'
check "with both IKE switches off the fragment stops the same way" '! runApp $( printf "%s\n" $appWords | grep -v "^MVPN_IKEV2=" ) MVPN_IKEV2=no MVPN_AMNEZIAWG=no && grep -q "ERROR: the application needs MVPN_WIREGUARD" "$checkRoot/run.out" && [ ! -s "$checkRoot/calls.log" ]'

check "a machine with AmneziaWG off installs" 'runApp $appWords MVPN_AMNEZIAWG=no'
check "the service environment holds the names the application reads, the secret and the two protocols" '[ "$( shellReads )" = "SWANMANAGER_ACCOUNTS_STORAGE_PATH=$checkRoot/etc/swanmanager/accounts
SWANMANAGER_CREDENTIALS_EXPORT_PATH=$checkRoot/etc/raddb/users
SWANMANAGER_JWT_SECRET=token-secret
SWANMANAGER_OS_CONFIGS_HOOK_COMMAND=/usr/local/sbin/mvpn-hook
SWANMANAGER_PROTOCOLS=ikev2 wireguard
SWANMANAGER_SWAN_VPN_POOL_IPV4=10.0.0.0/16
SWANMANAGER_SWAN_VPN_POOL_IPV6=fd00::/80
SWANMANAGER_WG_CONFIG_PATH=$checkRoot/etc/wireguard/wg0.conf
SWANMANAGER_WG_SERVER_HOST=vpn.example.test
SWANMANAGER_WG_SERVER_PORT=40127
SWANMANAGER_WG_SERVER_PRIVATE=wg-key
SWANMANAGER_WG_VPN_POOL_IPV4=10.1.0.0/16
SWANMANAGER_WG_VPN_POOL_IPV6=fd00:1::/80" ]'
check "the reader of the application gets the same names and values as the shell" '[ -n "$( appReads )" ] && [ "$( appReads )" = "$( shellReads )" ]'
check "the environment is closed to others, given to the service group, and no scratch file is left" '[ "$( ls -l "$checkRoot/etc/swanmanager/.env" | cut -c1-10 )" = "-rw-r-----" ] && grep -q -x "chgrp mvpn $checkRoot/etc/swanmanager/.env" "$checkRoot/calls.log" && [ "$( ls -A "$checkRoot/etc/swanmanager" | tr "\n" " " )" = ".env accounts data " ]'
check "the service user is made by the installer and joins the two groups" 'grep -q -x "myx.common lib/installUser mvpn VPN service" "$checkRoot/calls.log" && grep -q -x "myx.common lib/installUserGroupMembership mvpn freeradius" "$checkRoot/calls.log" && grep -q -x "myx.common lib/installUserGroupMembership mvpn wheel" "$checkRoot/calls.log"'
check "the service is set to run as that user and enabled" 'grep -q -x "sysrc swanmanager_user=mvpn" "$checkRoot/calls.log" && grep -q -x "sysrc swanmanager_enable=YES" "$checkRoot/calls.log"'
check "the service group gets the WireGuard conf and the RADIUS users file" '[ "$( ls -ld "$checkRoot/etc/wireguard" "$checkRoot/etc/wireguard/wg0.conf" | cut -c1-10 | tr "\n" " " )" = "drwxrwx--- -rw-rw---- " ] && grep -q -x "chgrp -R mvpn $checkRoot/etc/wireguard" "$checkRoot/calls.log" && [ "$( ls -l "$checkRoot/etc/raddb/users" | cut -c5-6 )" = rw ]'
check "the AmneziaWG folder is left as it was" '[ "$( ls -ld "$checkRoot/etc/amnezia" | cut -c1-10 )" = "drwx------" ] && ! grep -q "amnezia" "$checkRoot/calls.log"'

newHost
check "a machine with AmneziaWG on installs" 'runApp $appWords MVPN_AMNEZIAWG=yes $amneziawgWords'
check "the environment names three protocols and ends with the AmneziaWG block" '[ "$( shellReads | grep -e "^SWANMANAGER_PROTOCOLS=" -e "^SWANMANAGER_AWG_" )" = "SWANMANAGER_AWG_CONFIG_PATH=$checkRoot/etc/amnezia/awg0.conf
SWANMANAGER_AWG_ENABLED=true
SWANMANAGER_AWG_H1=11
SWANMANAGER_AWG_H2=22
SWANMANAGER_AWG_H3=33
SWANMANAGER_AWG_H4=44
SWANMANAGER_AWG_JC=7
SWANMANAGER_AWG_JMAX=1000
SWANMANAGER_AWG_JMIN=50
SWANMANAGER_AWG_S1=86
SWANMANAGER_AWG_S2=574
SWANMANAGER_AWG_SERVER_HOST=vpn.example.test
SWANMANAGER_AWG_SERVER_PORT=40128
SWANMANAGER_AWG_SERVER_PRIVATE=awg-key
SWANMANAGER_AWG_VPN_POOL_IPV4=10.2.0.0/16
SWANMANAGER_AWG_VPN_POOL_IPV6=fd00:2::/80
SWANMANAGER_PROTOCOLS=ikev2 wireguard amneziawg" ]'
check "and the reader of the application gets the same" '[ "$( appReads )" = "$( shellReads )" ]'
check "the service group gets the AmneziaWG conf too" '[ "$( ls -ld "$checkRoot/etc/amnezia" "$checkRoot/etc/amnezia/awg0.conf" | cut -c1-10 | tr "\n" " " )" = "drwxrwx--- -rw-rw---- " ] && grep -q -x "chgrp -R mvpn $checkRoot/etc/amnezia" "$checkRoot/calls.log"'

check "a secret with shell characters is read back whole by both readers" 'newHost && runApp $( printf "%s\n" $appWords | grep -v "^MVPN_JWT_SECRET=" ) MVPN_AMNEZIAWG=no "MVPN_JWT_SECRET=a b\$c\"d#e" && [ "$( shellReads | grep "^SWANMANAGER_JWT_SECRET=" )" = "SWANMANAGER_JWT_SECRET=a b\$c\"d#e" ] && [ "$( appReads )" = "$( shellReads )" ]'
cp "$checkRoot/etc/swanmanager/.env" "$checkRoot/kept.env"
for badSecret in "it$( printf '\047' )s" 'back\slash' ; do
	check "a secret the two readers would read differently stops the install, says why, and leaves the environment as it was: $badSecret" '! runApp $( printf "%s\n" $appWords | grep -v "^MVPN_JWT_SECRET=" ) MVPN_AMNEZIAWG=no "MVPN_JWT_SECRET=$badSecret" && grep -q "ERROR: a value of the service environment holds a quote or a backslash" "$checkRoot/run.out" && cmp -s "$checkRoot/kept.env" "$checkRoot/etc/swanmanager/.env" && [ "$( ls -A "$checkRoot/etc/swanmanager" | tr "\n" " " )" = ".env accounts data " ]'
done

for hostFile in os-services-rc.d/swanmanager os-commands/mvpn-hook os-commands/mvpn-hook-root os-commands/swanmanager-periodic os-commands/swanmanager-upgrade ; do
	check "the host file $hostFile parses" '[ -f "$machineRoot/data/$hostFile" ] && bash -n "$machineRoot/data/$hostFile"'
done
check "no host file names the deploy user" '! grep -r -l "MDCI_USER" "$machineRoot/data/os-services-rc.d" "$machineRoot/data/os-commands" "$machineRoot/data/sudoers.d" "$machineRoot/data/cron.d"'
check "the cron row runs the periodic command as mvpn" 'grep -q -x "@every_minute mvpn /usr/local/sbin/swanmanager-periodic" "$machineRoot/data/cron.d/swanmanager-periodic"'
check "the upgrade command reads its own source folder, and gives the application to mvpn" 'grep -q -x -F "test -d \"\$APP_SRC/swanmanager\" || { echo \"ERROR: no application source at \$APP_SRC\" >&2 ; exit 1 ; }" "$machineRoot/data/os-commands/swanmanager-upgrade" && grep -q -x -F "\"\$APP_SRC/\" \$APP_DIR/" "$machineRoot/data/os-commands/swanmanager-upgrade" && grep -q -x "chown -R mvpn:mvpn \$APP_DIR" "$machineRoot/data/os-commands/swanmanager-upgrade"'
check "the hook and the sudo rule name the command where the floor places it" 'grep -q -x "sudo /usr/local/sbin/mvpn-hook-root" "$machineRoot/data/os-commands/mvpn-hook" && grep -q -x "%wheel ALL= NOPASSWD: /usr/local/sbin/mvpn-hook-root" "$machineRoot/data/sudoers.d/90-swanmanager"'

check "the machine runs the application fragment and installs python and pip" 'grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.2.app.txt" "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:OS_PACKAGES:insert:python311" "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:OS_PACKAGES:insert:py311-pip" "$machineRoot/project.inf"'
check "the machine stages and places the application source" 'grep -q -F "image-prepare:sync-source-files:.:data/swanmanager-app:swanmanager-app" "$machineRoot/project.inf" && grep -q -F "image-install:deploy-sync-files:swanmanager-app:/usr/local/mdci-files/swanmanager-app" "$machineRoot/project.inf" && [ -f "$machineRoot/data/swanmanager-app/requirements.txt" ]'
check "the machine defines no deploy user" '! grep -q "context-variable:MDCI_USER:" "$machineRoot/project.inf"'

echo "$failCount failed"
[ "$failCount" = 0 ]
