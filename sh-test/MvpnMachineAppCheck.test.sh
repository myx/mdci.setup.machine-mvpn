#!/usr/bin/env bash
#
# The application fragment makes the service user mvpn, writes the service
# environment whole with the names the application reads, one switch per backend
# and the portal keys file, and gives the service group the tunnel confs.
# It stops loudly with no portal keys. The host files the floor places are
# checked as files. The fragment runs with /usr/local/etc moved into the check
# folder and the host commands replaced by stubs that log, so the paths in the
# environment it writes start at the check folder.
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
	env -i sh -c '. "$1" ; env' sh "$checkRoot/etc/vpnmanager/.env" | grep '^MVPN_' | LC_ALL=C sort
}

appReads() {
	"${MVPN_APP_PYTHON:-python3}" -c 'import dotenv, sys ; print("\n".join(sorted(readName + "=" + readValue for readName, readValue in dotenv.dotenv_values(sys.argv[1]).items())))' "$checkRoot/etc/vpnmanager/.env"
}

appWords="MVPN_NAME=vpn.example.test MVPN_JWKS=portal-keys-1 MVPN_IKEV2=yes MVPN_IKEV1=no MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=no MVPN_OPENVPN=no MVPN_SSTP=no MVPN_POOL_IPV4_IKE=10.0.0.0/16 MVPN_POOL_IPV6_IKE=fd00::/80 MVPN_WIREGUARD_PORT=40127 MVPN_POOL_IPV4_WIREGUARD=10.1.0.0/16 MVPN_POOL_IPV6_WIREGUARD=fd00:1::/80"
amneziawgWords="MVPN_AMNEZIAWG_PORT=40128 MVPN_POOL_IPV4_AMNEZIAWG=10.2.0.0/16 MVPN_POOL_IPV6_AMNEZIAWG=fd00:2::/80 MVPN_AMNEZIAWG_JC=7 MVPN_AMNEZIAWG_JMIN=50 MVPN_AMNEZIAWG_JMAX=1000 MVPN_AMNEZIAWG_S1=86 MVPN_AMNEZIAWG_S2=574 MVPN_AMNEZIAWG_H1=11 MVPN_AMNEZIAWG_H2=22 MVPN_AMNEZIAWG_H3=33 MVPN_AMNEZIAWG_H4=44"

newHost
check "with no portal keys the fragment stops, names it and does nothing" '! runApp $( printf "%s\n" $appWords | grep -v "^MVPN_JWKS=" ) && grep -q "ERROR: MVPN_JWKS is not set" "$checkRoot/run.out" && [ ! -s "$checkRoot/calls.log" ] && [ ! -e "$checkRoot/etc/vpnmanager" ]'

check "a machine with AmneziaWG off installs" 'runApp $appWords'
check "the portal keys file holds the keys of the instance project" '[ "$( cat "$checkRoot/etc/vpnmanager/jwks.json" )" = "portal-keys-1" ]'
check "the service environment holds the names the application reads, the four switches, the portal keys path and the accepted origins" '[ "$( shellReads )" = "MVPN_ACCOUNTS_STORAGE_PATH=$checkRoot/etc/vpnmanager/accounts
MVPN_AWG_ENABLED=false
MVPN_CORS_ORIGINS=*
MVPN_CREDENTIALS_EXPORT_PATH=$checkRoot/etc/raddb/users
MVPN_IPSEC_ENABLED=true
MVPN_JWKS_PATH=$checkRoot/etc/vpnmanager/jwks.json
MVPN_LOCK_FILE_PATH=$checkRoot/etc/vpnmanager/vpnmanager.lock
MVPN_OPENVPN_ENABLED=false
MVPN_OS_CONFIGS_HOOK_COMMAND=/usr/local/sbin/mvpn-hook
MVPN_OS_RELATED_DIR_PATH=$checkRoot/etc/vpnmanager/data
MVPN_SWAN_CLUSTER_CONFIG_PATH=$checkRoot/etc/vpnmanager/swan-cluster.conf
MVPN_SWAN_VPN_POOL_IPV4=10.0.0.0/16
MVPN_SWAN_VPN_POOL_IPV6=fd00::/80
MVPN_WG_CONFIG_PATH=$checkRoot/etc/wireguard/wg0.conf
MVPN_WG_ENABLED=true
MVPN_WG_SERVER_HOST=vpn.example.test
MVPN_WG_SERVER_PORT=40127
MVPN_WG_SERVER_PRIVATE=wg-key
MVPN_WG_VPN_POOL_IPV4=10.1.0.0/16
MVPN_WG_VPN_POOL_IPV6=fd00:1::/80" ]'
check "the reader of the application gets the same names and values as the shell" '[ -n "$( appReads )" ] && [ "$( appReads )" = "$( shellReads )" ]'
check "the environment is closed to others, given to the service group, and no scratch file is left" '[ "$( ls -l "$checkRoot/etc/vpnmanager/.env" | cut -c1-10 )" = "-rw-r-----" ] && grep -q -x "chgrp mvpn $checkRoot/etc/vpnmanager/.env" "$checkRoot/calls.log" && [ "$( ls -A "$checkRoot/etc/vpnmanager" | tr "\n" " " )" = ".env accounts data jwks.json " ]'
check "the service user is made by the installer and joins the two groups" 'grep -q -x "myx.common lib/installUser mvpn VPN service" "$checkRoot/calls.log" && grep -q -x "myx.common lib/installUserGroupMembership mvpn freeradius" "$checkRoot/calls.log" && grep -q -x "myx.common lib/installUserGroupMembership mvpn wheel" "$checkRoot/calls.log"'
check "the service is set to run as that user and enabled" 'grep -q -x "sysrc vpnmanager_user=mvpn" "$checkRoot/calls.log" && grep -q -x "sysrc vpnmanager_enable=YES" "$checkRoot/calls.log"'
check "the service group gets the WireGuard conf and the RADIUS users file" '[ "$( ls -ld "$checkRoot/etc/wireguard" "$checkRoot/etc/wireguard/wg0.conf" | cut -c1-10 | tr "\n" " " )" = "drwxrwx--- -rw-rw---- " ] && grep -q -x "chgrp -R mvpn $checkRoot/etc/wireguard" "$checkRoot/calls.log" && [ "$( ls -l "$checkRoot/etc/raddb/users" | cut -c5-6 )" = rw ]'
check "the AmneziaWG folder is left as it was" '[ "$( ls -ld "$checkRoot/etc/amnezia" | cut -c1-10 )" = "drwx------" ] && ! grep -q "amnezia" "$checkRoot/calls.log"'

newHost
check "a machine with AmneziaWG on installs" 'runApp $appWords MVPN_AMNEZIAWG=yes $amneziawgWords'
check "the environment turns three switches on and ends with the AmneziaWG block" '[ "$( shellReads | grep -e "^MVPN_.*_ENABLED=" -e "^MVPN_AWG_" )" = "MVPN_AWG_CONFIG_PATH=$checkRoot/etc/amnezia/awg0.conf
MVPN_AWG_ENABLED=true
MVPN_AWG_H1=11
MVPN_AWG_H2=22
MVPN_AWG_H3=33
MVPN_AWG_H4=44
MVPN_AWG_JC=7
MVPN_AWG_JMAX=1000
MVPN_AWG_JMIN=50
MVPN_AWG_S1=86
MVPN_AWG_S2=574
MVPN_AWG_SERVER_HOST=vpn.example.test
MVPN_AWG_SERVER_PORT=40128
MVPN_AWG_SERVER_PRIVATE=awg-key
MVPN_AWG_VPN_POOL_IPV4=10.2.0.0/16
MVPN_AWG_VPN_POOL_IPV6=fd00:2::/80
MVPN_IPSEC_ENABLED=true
MVPN_OPENVPN_ENABLED=false
MVPN_WG_ENABLED=true" ]'
check "and the reader of the application gets the same" '[ "$( appReads )" = "$( shellReads )" ]'
check "the service group gets the AmneziaWG conf too" '[ "$( ls -ld "$checkRoot/etc/amnezia" "$checkRoot/etc/amnezia/awg0.conf" | cut -c1-10 | tr "\n" " " )" = "drwxrwx--- -rw-rw---- " ] && grep -q -x "chgrp -R mvpn $checkRoot/etc/amnezia" "$checkRoot/calls.log"'

check "a machine with IKE and WireGuard off installs with those two switches off" 'newHost && runApp $( printf "%s\n" $appWords | grep -v "^MVPN_IKEV2=" | grep -v "^MVPN_WIREGUARD=" ) MVPN_IKEV2=no MVPN_WIREGUARD=no && shellReads | grep -q -x "MVPN_IPSEC_ENABLED=false" && shellReads | grep -q -x "MVPN_WG_ENABLED=false"'
check "a portal keys value holding quotes and a backslash lands whole in the keys file" 'newHost && runApp $( printf "%s\n" $appWords | grep -v "^MVPN_JWKS=" ) "MVPN_JWKS={\"keys\":[\"a\\b\"]}" && [ "$( cat "$checkRoot/etc/vpnmanager/jwks.json" )" = "{\"keys\":[\"a\\b\"]}" ]'
cp "$checkRoot/etc/vpnmanager/.env" "$checkRoot/kept.env"
for badName in "it$( printf '\047' )s" 'back\slash' ; do
	check "a value of the environment the two readers would read differently stops the install, says why, and leaves the environment as it was: $badName" '! runApp $( printf "%s\n" $appWords | grep -v "^MVPN_NAME=" ) "MVPN_NAME=$badName" && grep -q "ERROR: a value of the service environment holds a quote or a backslash" "$checkRoot/run.out" && cmp -s "$checkRoot/kept.env" "$checkRoot/etc/vpnmanager/.env" && [ "$( ls -A "$checkRoot/etc/vpnmanager" | tr "\n" " " )" = ".env accounts data jwks.json " ]'
done

for hostFile in os-services-rc.d/vpnmanager os-commands/mvpn-hook os-commands/mvpn-hook-root os-commands/vpnmanager-periodic os-commands/vpnmanager-upgrade ; do
	check "the host file $hostFile parses" '[ -f "$machineRoot/data/$hostFile" ] && bash -n "$machineRoot/data/$hostFile"'
done
check "no host file names the deploy user" '! grep -r -l "MDCI_USER" "$machineRoot/data/os-services-rc.d" "$machineRoot/data/os-commands" "$machineRoot/data/sudoers.d" "$machineRoot/data/cron.d"'
check "the cron row runs the periodic command as mvpn" 'grep -q -x "@every_minute mvpn /usr/local/sbin/vpnmanager-periodic" "$machineRoot/data/cron.d/vpnmanager-periodic"'
check "the upgrade command reads its own source folder, and gives the application to mvpn" 'grep -q -x -F "test -d \"\$APP_SRC/vpnmanager\" || { echo \"ERROR: no application source at \$APP_SRC\" >&2 ; exit 1 ; }" "$machineRoot/data/os-commands/vpnmanager-upgrade" && grep -q -x -F "\"\$APP_SRC/\" \$APP_DIR/" "$machineRoot/data/os-commands/vpnmanager-upgrade" && grep -q -x "chown -R mvpn:mvpn \$APP_DIR" "$machineRoot/data/os-commands/vpnmanager-upgrade"'
check "the hook and the sudo rule name the command where the floor places it" 'grep -q -x "sudo /usr/local/sbin/mvpn-hook-root" "$machineRoot/data/os-commands/mvpn-hook" && grep -q -x "%wheel ALL= NOPASSWD: /usr/local/sbin/mvpn-hook-root" "$machineRoot/data/sudoers.d/90-vpnmanager"'

check "the machine runs the application fragment and installs python and pip" 'grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.2.app.txt" "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:OS_PACKAGES:insert:python311" "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:OS_PACKAGES:insert:py311-pip" "$machineRoot/project.inf"'
check "the machine stages and places the application source" 'grep -q -F "image-prepare:sync-source-files:.:data/vpnmanager-app:vpnmanager-app" "$machineRoot/project.inf" && grep -q -F "image-install:deploy-sync-files:vpnmanager-app:/usr/local/mdci-files/vpnmanager-app" "$machineRoot/project.inf" && [ -f "$machineRoot/data/vpnmanager-app/requirements.txt" ]'
check "the machine defines no deploy user" '! grep -q "context-variable:MDCI_USER:" "$machineRoot/project.inf"'

echo "$failCount failed"
[ "$failCount" = 0 ]
