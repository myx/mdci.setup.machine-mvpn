#!/usr/bin/env bash
#
# The application fragment, and the host commands of the service. They run with
# /usr/local/etc moved into the check folder and the host commands as stubs.
# The stub folder stands before the PATH of the caller: a command that no stub
# names runs as the host has it.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
[ -f "$machineRoot/host/install/machine-mvpn.2.app.txt" ] || { echo 'FAIL no application fragment to check' ; exit 1 ; }
"${MVPN_APP_PYTHON:-python3}" -c 'import dotenv' 2> /dev/null || { echo 'FAIL no Python with the packages of the application: name one in MVPN_APP_PYTHON' ; exit 1 ; }
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineAppCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin"
printf '%s\n' '#!/bin/sh' "[ -f \"$checkRoot/has-user\" ]" > "$checkRoot/bin/id"
for stubName in sysrc myx.common chgrp chown pw ; do
	printf '%s\n' '#!/bin/sh' "echo \"$stubName \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/$stubName"
done
printf '%s\n' '#!/bin/sh' 'exec python3 "$@"' > "$checkRoot/bin/python3.12"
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

# config.py reads the service environment with dotenv: the shell reading is the second reading it is held against
shellReads() {
	env -i sh -c '. "$1" ; env' sh "$checkRoot/etc/vpnmanager/.env" | grep '^MVPN_' | sort
}

appReads() {
	"${MVPN_APP_PYTHON:-python3}" -c 'import dotenv, sys ; print("\n".join(sorted(readName + "=" + readValue for readName, readValue in dotenv.dotenv_values(sys.argv[1]).items())))' "$checkRoot/etc/vpnmanager/.env"
}

appWords="MVPN_NAME=vpn.example.test MVPN_JWKS=portal-keys-1 MVPN_IKEV2=yes MVPN_WIREGUARD=yes MVPN_AMNEZIAWG=no MVPN_OPENVPN=no MVPN_SSTP=no MVPN_POOL_IPV4_IKE=10.0.0.0/16 MVPN_POOL_IPV6_IKE=fd00::/80 MVPN_WIREGUARD_PORT=40127 MVPN_POOL_IPV4_WIREGUARD=10.1.0.0/16 MVPN_POOL_IPV6_WIREGUARD=fd00:1::/80"
amneziawgWords="MVPN_AMNEZIAWG_PORT=40128 MVPN_POOL_IPV4_AMNEZIAWG=10.2.0.0/16 MVPN_POOL_IPV6_AMNEZIAWG=fd00:2::/80 MVPN_AMNEZIAWG_JC=7 MVPN_AMNEZIAWG_JMIN=50 MVPN_AMNEZIAWG_JMAX=1000 MVPN_AMNEZIAWG_S1=86 MVPN_AMNEZIAWG_S2=574 MVPN_AMNEZIAWG_H1=11 MVPN_AMNEZIAWG_H2=22 MVPN_AMNEZIAWG_H3=33 MVPN_AMNEZIAWG_H4=44"

newHost
check "with no portal keys the fragment stops, names it and does nothing" '! runApp $( printf "%s\n" $appWords | grep -v "^MVPN_JWKS=" ) && grep -q "ERROR: MVPN_JWKS is not set" "$checkRoot/run.out" && [ ! -s "$checkRoot/calls.log" ] && [ ! -e "$checkRoot/etc/vpnmanager" ]'

check "a machine with AmneziaWG off installs" 'runApp $appWords'
check "the portal keys file holds the keys of the instance project" '[ "$( < "$checkRoot/etc/vpnmanager/jwks.json" )" = "portal-keys-1" ]'
check "the service environment holds the names the application reads, the four switches, the portal keys path and the accepted origins" '[ "$( shellReads )" = "MVPN_ACCOUNTS_STORAGE_PATH=$checkRoot/etc/vpnmanager/accounts
MVPN_AWG_ENABLED=false
MVPN_CORS_ORIGINS=*
MVPN_CREDENTIALS_EXPORT_PATH=$checkRoot/etc/vpnmanager/radius.users
MVPN_DIRECT_NETWORKS=
MVPN_IPSEC_ENABLED=true
MVPN_JWKS_PATH=$checkRoot/etc/vpnmanager/jwks.json
MVPN_LOCK_FILE_PATH=$checkRoot/etc/vpnmanager/vpnmanager.lock
MVPN_OPENVPN_ENABLED=false
MVPN_OS_CONFIGS_HOOK_COMMAND=/usr/local/sbin/mvpn-hook
MVPN_OS_RELATED_DIR_PATH=$checkRoot/etc/vpnmanager/data
MVPN_SWAN_CLUSTER_CONFIG_PATH=$checkRoot/etc/vpnmanager/swan-cluster.conf
MVPN_SWAN_COMMAND=/usr/local/sbin/mvpn-swan
MVPN_SWAN_VPN_POOL_IPV4=10.0.0.0/16
MVPN_SWAN_VPN_POOL_IPV6=fd00::/80
MVPN_WG_CONFIG_PATH=$checkRoot/etc/vpnmanager/wg0.peers
MVPN_WG_ENABLED=true
MVPN_WG_SERVER_HOST=vpn.example.test
MVPN_WG_SERVER_PORT=40127
MVPN_WG_SERVER_PRIVATE=wg-key
MVPN_WG_VPN_POOL_IPV4=10.1.0.0/16
MVPN_WG_VPN_POOL_IPV6=fd00:1::/80" ]'
check "the direct networks of the instance project reach the service environment as one value" 'runApp $appWords "MVPN_DIRECT_NETWORKS=198.51.100.0/24 2001:db8:5::/48" && [ "$( shellReads | grep "^MVPN_DIRECT_NETWORKS=" )" = "MVPN_DIRECT_NETWORKS=198.51.100.0/24 2001:db8:5::/48" ] && runApp $appWords'
check "the reader of the application gets the same names and values as the shell" '[ -n "$( appReads )" ] && [ "$( appReads )" = "$( shellReads )" ]'
check "the environment is closed to others, given to the service group, and no scratch file is left" '[ "$( ls -l "$checkRoot/etc/vpnmanager/.env" | cut -c1-10 )" = "-rw-r-----" ] && grep -q -x "chgrp mvpn $checkRoot/etc/vpnmanager/\.env\.[A-Za-z0-9]*" "$checkRoot/calls.log" && [ "$( ls -A "$checkRoot/etc/vpnmanager" | tr "\n" " " )" = ".env accounts data jwks.json radius.users vpnmanager.lock wg0.peers " ]'
check "the manager folder is closed to writes of the service: root owns it and only the two folders in it are the service's" '[ "$( ls -ld "$checkRoot/etc/vpnmanager" | cut -c1-10 )" = "drwxr-x---" ] && grep -q -x "chown root:mvpn $checkRoot/etc/vpnmanager" "$checkRoot/calls.log" && grep -q -x "chown -R mvpn $checkRoot/etc/vpnmanager/accounts" "$checkRoot/calls.log" && ! grep -q "chown -R mvpn[^ ]* $checkRoot/etc/vpnmanager$" "$checkRoot/calls.log"'
check "an environment that is a link stops the install, and the file behind it is left as it was" 'mv "$checkRoot/etc/vpnmanager/.env" "$checkRoot/env.aside" && echo kept > "$checkRoot/victim" && ln -s "$checkRoot/victim" "$checkRoot/etc/vpnmanager/.env" && ! runApp $appWords && [ "$( < "$checkRoot/victim" )" = kept ] ; linkStatus=$? ; rm -f "$checkRoot/etc/vpnmanager/.env" ; mv "$checkRoot/env.aside" "$checkRoot/etc/vpnmanager/.env" ; runApp $appWords && [ $linkStatus = 0 ]'
check "the service writes the RADIUS logins to a file of its own, never the users file of RADIUS" '[ "$( ls -l "$checkRoot/etc/vpnmanager/radius.users" | cut -c1-10 )" = "-rw-rw----" ] && [ "$( ls -l "$checkRoot/etc/raddb/users" | cut -c6 )" != w ]'
check "the account folder, which holds the secrets and keys, is closed to others" '[ "$( ls -ld "$checkRoot/etc/vpnmanager/accounts" | cut -c1-10 )" = "drwxr-x---" ]'
check "the service user is made with no login and no home of its own, and is in neither wheel nor freeradius" 'grep -q -x "pw useradd mvpn -c VPN service -d /var/empty -s /bin/sh" "$checkRoot/calls.log" && ! grep -q "myx.common" "$checkRoot/calls.log" && ! grep -q installUserGroupMembership "$checkRoot/calls.log" && grep -q -x "pw groupmod wheel -d mvpn" "$checkRoot/calls.log" && grep -q -x "pw groupmod freeradius -d mvpn" "$checkRoot/calls.log"'
check "the service is enabled, and rc is given no user to switch to" '! grep -q "vpnmanager_user" "$checkRoot/calls.log" && grep -q -x "sysrc vpnmanager_enable=YES" "$checkRoot/calls.log"'
check "a user that stands is not made or touched again" ': > "$checkRoot/has-user" && runApp $appWords && ! grep -q -E "useradd|usermod|installUser" "$checkRoot/calls.log"'
for plantedLine in 'PostUp = id' '  preup=id' 'PostDown = id' ; do
	check "a tunnel conf that holds a command stops the install and names the conf: $plantedLine" 'cp "$checkRoot/etc/wireguard/wg0.conf" "$checkRoot/conf.aside" && printf "%s\n" "$plantedLine" >> "$checkRoot/etc/wireguard/wg0.conf" && ! runApp $appWords && grep -q "ERROR: .*wg0.conf" "$checkRoot/run.out" ; plantStatus=$? ; cp "$checkRoot/conf.aside" "$checkRoot/etc/wireguard/wg0.conf" ; runApp $appWords && [ $plantStatus = 0 ]'
done
check "the WireGuard conf, whose commands root runs, stays closed to the service group" '[ "$( ls -ld "$checkRoot/etc/wireguard" "$checkRoot/etc/wireguard/wg0.conf" | cut -c1-10 | tr "\n" " " )" = "drwx------ -rw------- " ] && ! grep -q "chgrp .*etc/wireguard" "$checkRoot/calls.log"'
check "a peers file that is a link stops the install, and the file behind it is left as it was" 'rm -f "$checkRoot/etc/vpnmanager/wg0.peers" && ln -s "$checkRoot/etc/wireguard/wg0.conf" "$checkRoot/etc/vpnmanager/wg0.peers" && ! runApp $appWords && [ "$( ls -l "$checkRoot/etc/wireguard/wg0.conf" | cut -c1-10 )" = "-rw-------" ] && rm -f "$checkRoot/etc/vpnmanager/wg0.peers" && runApp $appWords'
check "the service group gets a peers file of its own and the RADIUS users file" 'grep -q -x "chgrp mvpn $checkRoot/etc/vpnmanager/wg0.peers" "$checkRoot/calls.log" && [ "$( ls -l "$checkRoot/etc/vpnmanager/wg0.peers" | cut -c1-10 )" = "-rw-rw----" ]'
check "a conf an earlier install opened to the service group is closed again" 'chmod 770 "$checkRoot/etc/wireguard" && chmod 660 "$checkRoot/etc/wireguard/wg0.conf" && runApp $appWords && grep -q -x "chown -R root:wheel $checkRoot/etc/wireguard" "$checkRoot/calls.log" && [ "$( ls -ld "$checkRoot/etc/wireguard" "$checkRoot/etc/wireguard/wg0.conf" | cut -c1-10 | tr "\n" " " )" = "drwx------ -rw------- " ]'
check "the AmneziaWG folder is left as it was" '[ "$( ls -ld "$checkRoot/etc/amnezia" | cut -c1-10 )" = "drwx------" ] && ! grep -q "amnezia" "$checkRoot/calls.log"'

newHost
check "a machine with AmneziaWG on installs" 'runApp $appWords MVPN_AMNEZIAWG=yes $amneziawgWords'
check "the environment turns three switches on and ends with the AmneziaWG block" '[ "$( shellReads | grep -e "^MVPN_.*_ENABLED=" -e "^MVPN_AWG_" )" = "MVPN_AWG_CONFIG_PATH=$checkRoot/etc/vpnmanager/awg0.peers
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
check "the AmneziaWG conf stays closed too, with a peers file for the service group" '[ "$( ls -ld "$checkRoot/etc/amnezia" "$checkRoot/etc/amnezia/awg0.conf" | cut -c1-10 | tr "\n" " " )" = "drwx------ -rw------- " ] && grep -q -x "chgrp mvpn $checkRoot/etc/vpnmanager/awg0.peers" "$checkRoot/calls.log"'

check "a machine with IKE and WireGuard off installs with those two switches off" 'newHost && runApp $( printf "%s\n" $appWords | grep -v "^MVPN_IKEV2=" | grep -v "^MVPN_WIREGUARD=" ) MVPN_IKEV2=no MVPN_WIREGUARD=no && shellReads | grep -q -x "MVPN_IPSEC_ENABLED=false" && shellReads | grep -q -x "MVPN_WG_ENABLED=false"'
check "a leftover MVPN_IKEV1=yes does not turn IPsec on" 'newHost && runApp $( printf "%s\n" $appWords | grep -v "^MVPN_IKEV2=" ) MVPN_IKEV2=no MVPN_IKEV1=yes && shellReads | grep -q -x "MVPN_IPSEC_ENABLED=false"'
check "a portal keys value holding quotes and a backslash lands whole in the keys file" 'newHost && runApp $( printf "%s\n" $appWords | grep -v "^MVPN_JWKS=" ) "MVPN_JWKS={\"keys\":[\"a\\b\"]}" && [ "$( < "$checkRoot/etc/vpnmanager/jwks.json" )" = "{\"keys\":[\"a\\b\"]}" ]'
cp "$checkRoot/etc/vpnmanager/.env" "$checkRoot/kept.env"
for badName in "it$( printf '\047' )s" 'back\slash' ; do
	check "a value of the environment the two readers would read differently stops the install, says why, and leaves the environment as it was: $badName" '! runApp $( printf "%s\n" $appWords | grep -v "^MVPN_NAME=" ) "MVPN_NAME=$badName" && grep -q "ERROR: a value of the service environment holds a quote or a backslash" "$checkRoot/run.out" && cmp -s "$checkRoot/kept.env" "$checkRoot/etc/vpnmanager/.env" && [ "$( ls -A "$checkRoot/etc/vpnmanager" | tr "\n" " " )" = ".env accounts data jwks.json radius.users vpnmanager.lock wg0.peers " ]'
done

for hostFile in os-services-rc.d/vpnmanager os-commands/mvpn-hook os-commands/mvpn-hook-root os-commands/vpnmanager-periodic os-commands/vpnmanager-upgrade ; do
	check "the host file $hostFile parses" '[ -f "$machineRoot/data/$hostFile" ] && bash -n "$machineRoot/data/$hostFile"'
done
check "no host file names the deploy user" '! grep -r -l "MDCI_USER" "$machineRoot/data/os-services-rc.d" "$machineRoot/data/os-commands" "$machineRoot/data/sudoers.d" "$machineRoot/data/cron.d"'
check "the cron row runs the periodic command as mvpn" 'grep -q -x "@every_minute mvpn /usr/local/sbin/vpnmanager-periodic" "$machineRoot/data/cron.d/vpnmanager-periodic"'
check "the upgrade command reads its own source folder, and gives the application to mvpn" 'grep -q -x -F "test -d \"\$APP_SRC/vpnmanager\" || { echo \"ERROR: no application source at \$APP_SRC\" >&2 ; exit 1 ; }" "$machineRoot/data/os-commands/vpnmanager-upgrade" && grep -q -x -F "\"\$APP_SRC/\" \$APP_DIR/" "$machineRoot/data/os-commands/vpnmanager-upgrade" && grep -q -x "chown -R root:wheel \$APP_DIR" "$machineRoot/data/os-commands/vpnmanager-upgrade"'
check "the upgrade installs the packages the source names, and gives the service no code and no folder" 'grep -q -x -F "pip install -r \"\$APP_SRC/requirements.txt\"" "$machineRoot/data/os-commands/vpnmanager-upgrade" && ! grep -q -E "chown.* (\"?mvpn|/usr/local/etc)" "$machineRoot/data/os-commands/vpnmanager-upgrade"'
check "the rc script keeps its pid file in /var/run and follows no link to it" 'grep -q -x "pidfile=\"/var/run/vpnmanager.pid\"" "$machineRoot/data/os-services-rc.d/vpnmanager" && grep -q -x "vpnmanager_user=\"\"" "$machineRoot/data/os-services-rc.d/vpnmanager" && grep -q "^command_args=\"-P \${pidfile} -u mvpn " "$machineRoot/data/os-services-rc.d/vpnmanager" && ! grep -q -E "chown|install -o" "$machineRoot/data/os-services-rc.d/vpnmanager"'
check "the hook and the sudo rules name the three commands of the package and nothing else, on a fixed path" 'grep -q -F "| sudo /usr/local/sbin/mvpn-hook-root" "$machineRoot/data/os-commands/mvpn-hook" && [ "$( < "$machineRoot/data/sudoers.d/90-vpnmanager" )" = "Defaults:mvpn secure_path=\"/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin\"
mvpn ALL= NOPASSWD: /usr/local/sbin/mvpn-hook-root
mvpn ALL= NOPASSWD: /usr/local/sbin/mvpn-awg-peer
mvpn ALL= NOPASSWD: /usr/local/sbin/mvpn-swan" ]'
check "each command of sudo names a fixed interpreter" '[ "$( head -1 "$machineRoot/data/os-commands/mvpn-hook-root" )" = "#!/bin/sh" ] && [ "$( head -1 "$machineRoot/data/os-commands/mvpn-awg-peer" )" = "#!/bin/sh" ] && [ "$( head -1 "$machineRoot/data/os-commands/mvpn-swan" )" = "#!/usr/local/vpnmanager_venv/bin/python3 -I" ] && grep -q "^PATH=/sbin:" "$machineRoot/data/os-commands/mvpn-hook-root" && grep -q "^PATH=/sbin:" "$machineRoot/data/os-commands/mvpn-awg-peer"'
check "each capture of the operator tools reads the account folder as the service user" '( for captureFile in "$machineRoot"/sh-lib/Swan*Capture.sh ; do [ "$( grep -c "opendir(my \$dh, \$dir)" "$captureFile" )" = "$( grep -c "getpwnam(\"mvpn\")" "$captureFile" )" ] || exit 1 ; done )'

check "the machine runs the application fragment and installs python and pip" 'grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.2.app.txt" "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:OS_PACKAGES:insert:python312" "$machineRoot/project.inf" && grep -q -F "image-install:context-variable:OS_PACKAGES:insert:py312-pip" "$machineRoot/project.inf" && ! grep -q -E "python311|py311" "$machineRoot/project.inf"'
check "the upgrade builds the environment with the python the machine installs" 'grep -q "^python3\.12 -m venv " "$machineRoot/data/os-commands/vpnmanager-upgrade"'
# typing-extensions before 4.6 does not load on Python 3.12
check "the pinned typing-extensions is one that loads on Python 3.12" 'awk -F"==|[.]" "\$1 == \"typing-extensions\" && (\$2 > 4 || (\$2 == 4 && \$3 >= 6)) { pinFits = 1 ; } END { exit ! pinFits ; }" "$machineRoot/data/vpnmanager-app/requirements.txt"'
check "the machine stages and places the application source" 'grep -q -F "image-prepare:sync-source-files:.:data/vpnmanager-app:vpnmanager-app" "$machineRoot/project.inf" && grep -q -F "image-install:deploy-sync-files:vpnmanager-app:/usr/local/mdci-files/vpnmanager-app" "$machineRoot/project.inf" && [ -f "$machineRoot/data/vpnmanager-app/requirements.txt" ]'
check "the machine defines no deploy user" '! grep -q "context-variable:MDCI_USER:" "$machineRoot/project.inf"'
mkdir -p "$checkRoot/hook-bin"
for stubName in logger ipfw service wg wg-quick awg awg-quick ; do
	printf '%s\n' '#!/bin/sh' "echo \"$stubName \$*\" >> \"$checkRoot/hook-calls.log\"" > "$checkRoot/hook-bin/$stubName"
done
chmod +x "$checkRoot/hook-bin"/*
mkdir -p "$checkRoot/hook-etc/vpnmanager/data"
echo '10.5.35.1 10.1.1.12 # one' > "$checkRoot/hook-etc/vpnmanager/data/ip4-rules.txt"
: > "$checkRoot/hook-etc/vpnmanager/data/ip6-rules.txt"
rm -f "$checkRoot/hook-bin/awg" "$checkRoot/hook-bin/awg-quick"
sed -e "s|/usr/local/etc/|$checkRoot/hook-etc/|g" -e "s|/usr/local/sbin/|$machineRoot/data/os-commands/|g" -e "s|^PATH=|PATH=$checkRoot/hook-bin:|" "$machineRoot/data/os-commands/mvpn-hook-root" > "$checkRoot/mvpn-hook-root"
# the hook of the service reads its rule files and hands the rows to the root command
sed -e "s|/usr/local/etc/|$checkRoot/hook-etc/|g" -e "s|sudo /usr/local/sbin/mvpn-hook-root|sh $checkRoot/mvpn-hook-root|" "$machineRoot/data/os-commands/mvpn-hook" > "$checkRoot/mvpn-hook"
check "the hook runs on a server that holds no mesh file" 'PATH="$checkRoot/hook-bin:$PATH" sh "$checkRoot/mvpn-hook" > "$checkRoot/hook.out" 2>&1'
check "it loads the exit rules and reloads RADIUS and WireGuard" 'grep -q -x "ipfw -qf table swan4 add 10.5.35.1 10.1.1.12" "$checkRoot/hook-calls.log" && grep -q -x "service radiusd reload" "$checkRoot/hook-calls.log" && grep -q "^wg syncconf wg0 " "$checkRoot/hook-calls.log"'
printf '%s\n' '#!/bin/sh' "echo \"wg \$*\" >> \"$checkRoot/hook-calls.log\"" 'exit 1' > "$checkRoot/hook-bin/wg"
printf '%s\n' '#!/bin/sh' "echo \"service \$*\" >> \"$checkRoot/hook-calls.log\"" '[ "$2" != status ] && [ "$2" != reload ]' > "$checkRoot/hook-bin/service"
printf '%s\n' '#!/bin/sh' 'exit 1' > "$checkRoot/hook-bin/awg"
chmod +x "$checkRoot/hook-bin/awg"
: > "$checkRoot/hook-calls.log"
check "with no WireGuard interface and RADIUS not yet running the hook ends well and touches neither" 'PATH="$checkRoot/hook-bin:$PATH" sh "$checkRoot/mvpn-hook" > "$checkRoot/hook.out" 2>&1 && ! grep -q -E "syncconf|radiusd reload" "$checkRoot/hook-calls.log"'
printf '%s\n' '#!/bin/sh' '[ "$2" != reload ]' > "$checkRoot/hook-bin/service"
check "a reload of RADIUS that fails fails the hook" '! PATH="$checkRoot/hook-bin:$PATH" sh "$checkRoot/mvpn-hook" > "$checkRoot/hook.out" 2>&1'
for badRule in 'swan4 10.0.0.1 10.0.0.2;id' 'swan4 -f 10.0.0.2' 'other 10.0.0.1 10.0.0.2' 'mvpnNoLan -f' 'mvpnNoLan 10.0.0.1;id' 'mvpnNoLan 10.0.0.1 10.0.0.2' 'mvpnPrivate 10.0.0.1' ; do
	check "a rule row that is no pair of addresses loads nothing: $badRule" ': > "$checkRoot/hook-calls.log" && ! echo "$badRule" | PATH="$checkRoot/hook-bin:$PATH" sh "$checkRoot/mvpn-hook-root" > "$checkRoot/hook.out" 2>&1 && ! grep -q ipfw "$checkRoot/hook-calls.log"'
done
check "a row of a direct network loads its table, by a swap, and is kept for boot" ': > "$checkRoot/hook-calls.log" && echo "mvpnDirect 198.51.100.0/24" | PATH="$checkRoot/hook-bin:$PATH" sh "$checkRoot/mvpn-hook-root" > "$checkRoot/hook.out" 2>&1 ; grep -q -x "ipfw -qf table mvpnDirectNew add 198.51.100.0/24" "$checkRoot/hook-calls.log" && grep -q -x "ipfw -q table mvpnDirect swap mvpnDirectNew" "$checkRoot/hook-calls.log" && grep -r -q -x "mvpnDirect 198.51.100.0/24" "$checkRoot/hook-etc"'
# the tunnel confs: root writes them from its own settings and mesh block and from the peers of the manager
for stubName in service wg awg awg-quick ; do
	printf '%s\n' '#!/bin/sh' "echo \"$stubName \$*\" >> \"$checkRoot/hook-calls.log\"" > "$checkRoot/hook-bin/$stubName"
done
chmod +x "$checkRoot/hook-bin"/*
mkdir -p "$checkRoot/hook-etc/wireguard" "$checkRoot/hook-etc/amnezia" "$checkRoot/hook-etc/raddb"
runHook() {
	: > "$checkRoot/hook-calls.log"
	PATH="$checkRoot/hook-bin:$PATH" sh "$checkRoot/mvpn-hook" > "$checkRoot/hook.out" 2>&1
}
oneKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
otherKey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
meshKey=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
printf '%s\n' '[Interface]' 'Address = 10.1.255.254/16' 'PrivateKey = server-key' 'ListenPort = 40127' 'Table = off' '# mvpn-mesh fx begin' '[Peer]' "PublicKey = $meshKey" 'AllowedIPs = 10.255.0.100/32, fc10::100/128' '# mvpn-mesh fx end' '' '#gone' '[Peer]' 'PublicKey = gone' 'AllowedIPs = 10.1.0.9/32' > "$checkRoot/hook-etc/wireguard/wg0.conf"
chmod 600 "$checkRoot/hook-etc/wireguard/wg0.conf"
printf '%s\n' '[Interface]' '' '#alice-phone' '[Peer]' "PublicKey = $oneKey" 'AllowedIPs = 10.1.0.1/32' '' '#! #alice-tablet' '#! [Peer]' "#! PublicKey = $otherKey" '#! AllowedIPs = 10.1.0.2/32' > "$checkRoot/hook-etc/vpnmanager/wg0.peers"
expectedConf="$( printf '%s\n' '[Interface]' 'Address = 10.1.255.254/16' 'PrivateKey = server-key' 'ListenPort = 40127' 'Table = off' '' '#alice-phone' '[Peer]' "PublicKey = $oneKey" 'AllowedIPs = 10.1.0.1/32' '' '#! #alice-tablet' '#! [Peer]' "#! PublicKey = $otherKey" '#! AllowedIPs = 10.1.0.2/32' '# mvpn-mesh fx begin' '[Peer]' "PublicKey = $meshKey" 'AllowedIPs = 10.255.0.100/32, fc10::100/128' '# mvpn-mesh fx end' )"
check "the hook writes the conf from its settings, the peers of the manager and the mesh block" 'runHook && [ "$( < "$checkRoot/hook-etc/wireguard/wg0.conf" )" = "$expectedConf" ] && [ "$( ls -l "$checkRoot/hook-etc/wireguard/wg0.conf" | cut -c1-10 )" = "-rw-------" ] && grep -q "^wg syncconf wg0 " "$checkRoot/hook-calls.log" && [ "$( ls -A "$checkRoot/hook-etc/wireguard" )" = wg0.conf ]'
cp "$checkRoot/hook-etc/wireguard/wg0.conf" "$checkRoot/kept.conf"
for badLine in 'AllowedIPs = 8.8.8.8/32' 'AllowedIPs = 10.2.0.1/32' 'PostUp = id' '[Interface]x' '#two words' "#name$( printf '\r' )x" '#! PostUp = id' "PublicKey = $oneKey PostUp" 'AllowedIPs = 0.0.0.0/0' ; do
	printf '%s\n' '[Peer]' "$badLine" > "$checkRoot/hook-etc/vpnmanager/wg0.peers"
	check "a peers file with any other line fails the hook and leaves the conf: $badLine" '! runHook && cmp -s "$checkRoot/kept.conf" "$checkRoot/hook-etc/wireguard/wg0.conf"'
done
printf '%s\n' "PublicKey = $oneKey" > "$checkRoot/hook-etc/vpnmanager/wg0.peers"
check "a peer line before any peer, which would join the interface, is refused too" '! runHook && cmp -s "$checkRoot/kept.conf" "$checkRoot/hook-etc/wireguard/wg0.conf"'
rm "$checkRoot/hook-etc/vpnmanager/wg0.peers"
ln -s "$checkRoot/kept.env" "$checkRoot/hook-etc/vpnmanager/wg0.peers"
check "a peers file that is a link is not read" '! runHook && cmp -s "$checkRoot/kept.conf" "$checkRoot/hook-etc/wireguard/wg0.conf"'
rm "$checkRoot/hook-etc/vpnmanager/wg0.peers"
cp "$checkRoot/hook-etc/wireguard/wg0.conf" "$checkRoot/conf.aside"
printf '%s\n' '[Interface]' 'Address = 10.1.255.254/16' 'PrivateKey = server-key' 'PostUp = id' > "$checkRoot/hook-etc/wireguard/wg0.conf"
cp "$checkRoot/hook-etc/wireguard/wg0.conf" "$checkRoot/planted.conf"
printf '%s\n' '[Peer]' "PublicKey = $oneKey" 'AllowedIPs = 10.1.0.1/32' > "$checkRoot/hook-etc/vpnmanager/wg0.peers"
check "a conf that holds a command is not written on or synced, and the hook says so" '! runHook && grep -q "holds a PreUp, PostUp" "$checkRoot/hook.out" && cmp -s "$checkRoot/planted.conf" "$checkRoot/hook-etc/wireguard/wg0.conf"'
cp "$checkRoot/conf.aside" "$checkRoot/hook-etc/wireguard/wg0.conf"
rm "$checkRoot/hook-etc/vpnmanager/wg0.peers"
printf '%s\n' '[Interface]' 'Address = 10.2.255.254/16, fd00:2::/80' 'PrivateKey = awg-key' 'Jc = 7' > "$checkRoot/hook-etc/amnezia/awg0.conf"
printf '%s\n' '[Peer]' "PublicKey = $oneKey" 'AllowedIPs = 10.2.0.1/32' > "$checkRoot/hook-etc/vpnmanager/awg0.peers"
check "the AmneziaWG conf is written and synced the same way" 'runHook && grep -q -x "Jc = 7" "$checkRoot/hook-etc/amnezia/awg0.conf" && grep -q -x "PublicKey = $oneKey" "$checkRoot/hook-etc/amnezia/awg0.conf" && grep -q "^awg syncconf awg0 " "$checkRoot/hook-calls.log"'
rm "$checkRoot/hook-etc/vpnmanager/awg0.peers"
# the RADIUS users file: root writes it from the logins of the service, line by line checked
echo old > "$checkRoot/hook-etc/raddb/users"
chmod 640 "$checkRoot/hook-etc/raddb/users"
printf '%s\n' 'alice-phone Cleartext-Password := "a,b c:=#$&! é ✓ 🔑"' '      Framed-Ip-Address := "10.0.0.1",' '      Framed-Ip-Netmask := "0.0.0.0/32"' '' 'bob-one Auth-Type := Reject' '      Cleartext-Password := "x",' '      Blocked := True,' '      Blocked-At := "2026-12-28T10:11:12.5"' '' > "$checkRoot/hook-etc/vpnmanager/radius.users"
check "the hook writes the RADIUS users file from the logins of the service, and keeps its mode" 'runHook && cmp -s "$checkRoot/hook-etc/vpnmanager/radius.users" "$checkRoot/hook-etc/raddb/users" && [ "$( ls -l "$checkRoot/hook-etc/raddb/users" | cut -c1-10 )" = "-rw-r-----" ] && [ "$( ls -A "$checkRoot/hook-etc/raddb" )" = users ]'
cp "$checkRoot/hook-etc/raddb/users" "$checkRoot/kept.users"
for badLine in 'DEFAULT Auth-Type := Accept' '$INCLUDE /tmp/x' '      Exec-Program-Wait := "/bin/sh"' 'a-b Cleartext-Password := "%{exec:/bin/id}"' 'a-b Exec-Program := "/bin/id"' '      Framed-Ip-Address := "1", Exec-Program := "/bin/id"' ; do
	printf '%s\n' "$badLine" > "$checkRoot/hook-etc/vpnmanager/radius.users"
	check "any other line of logins fails the hook and leaves the users file: $badLine" '! runHook && cmp -s "$checkRoot/kept.users" "$checkRoot/hook-etc/raddb/users"'
done
rm "$checkRoot/hook-etc/vpnmanager/radius.users"
# the one AmneziaWG call of the service that needs root
sed -e "s|/usr/local/etc/|$checkRoot/hook-etc/|g" -e "s|^PATH=|PATH=$checkRoot/hook-bin:|" "$machineRoot/data/os-commands/mvpn-awg-peer" > "$checkRoot/mvpn-awg-peer" 2> /dev/null
cp "$machineRoot/data/os-commands/mvpn-awg-peer.awk" "$checkRoot/"
printf '%s\n' '#!/bin/sh' "echo \"awg \$*\" >> \"$checkRoot/hook-calls.log\"" > "$checkRoot/hook-bin/awg"
check "the AmneziaWG command adds and removes one peer" ': > "$checkRoot/hook-calls.log" && sh "$checkRoot/mvpn-awg-peer" add "$oneKey" 10.2.0.1/32 && sh "$checkRoot/mvpn-awg-peer" remove "$oneKey" && [ "$( < "$checkRoot/hook-calls.log" )" = "awg set awg0 peer $oneKey allowed-ips 10.2.0.1/32
awg set awg0 peer $oneKey remove" ]'
for badCall in "add $oneKey 10.1.0.1/32" "add $oneKey 8.8.8.8/32" "add $oneKey 10.2.999.1/32" "add $oneKey 0.0.0.0/0" "add $oneKey" 'remove short' "set awg0 private-key /etc/master.passwd" "remove $oneKey private-key /etc/master.passwd" ; do
	check "and nothing else: $badCall" ': > "$checkRoot/hook-calls.log" && [ -s "$checkRoot/mvpn-awg-peer" ] && ! sh "$checkRoot/mvpn-awg-peer" $badCall > "$checkRoot/hook.out" 2>&1 && [ ! -s "$checkRoot/hook-calls.log" ]'
done
check "a key holding an accented letter is refused under a UTF-8 locale too" ': > "$checkRoot/hook-calls.log" && ! LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 sh "$checkRoot/mvpn-awg-peer" add "é${oneKey#?}" 10.2.0.1/32 > "$checkRoot/hook.out" 2>&1 && [ ! -s "$checkRoot/hook-calls.log" ]'
# the two strongSwan calls of the service that need the charon socket
swanRun() {
	"${MVPN_APP_PYTHON:-python3}" -I -B "$machineRoot/sh-test/MvpnMachineSwanStub.py" "$machineRoot/data/os-commands/mvpn-swan" "$@" 2>&1
}
check "the strongSwan command lists the sessions as JSON" '[ "$( swanRun list )" = "[{\"ike\": {\"uniqueid\": \"7\", \"remote-eap-id\": \"alice-phone\", \"child-sas\": {\"net-1\": {\"bytes-in\": \"5\"}}, \"local-vips\": [\"10.0.0.1\"]}}]" ]'
check "it ends one session by its number" '[ "$( swanRun terminate 7 )" = "terminate 7 True" ]'
check "and takes nothing else" '! swanRun load-conn x > "$checkRoot/hook.out" && ! swanRun terminate "7;x" > "$checkRoot/hook.out" && ! swanRun terminate > "$checkRoot/hook.out"'
check "and it has no part of the mesh" '! grep -q -i tinc "$machineRoot/data/os-commands/mvpn-hook-root"'
check "the application and the host commands hold no old name" '! grep -r -n -E "authoriztion|rados|list_user_slugs|set_last_login|fill_raddb_and_wg|fill-raddb-and-wg|update[-_]last[-_]login" "$machineRoot/data/vpnmanager-app" "$machineRoot/data/os-commands"'

echo "$failCount failed"
[ "$failCount" = 0 ]
