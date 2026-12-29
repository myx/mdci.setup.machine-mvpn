#!/usr/bin/env bash
#
# The OpenVPN server of the machine, its fragments run with /usr/local/etc moved
# into the check folder and host commands as stubs. openssl is the host's own.
# The stub folder stands before the PATH of the caller: a command that no stub
# names runs as the host has it.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineOpenvpnCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin"
for stubName in pkg sysrc myx.common chgrp chown pw service swanctl monit ; do
	printf '%s\n' '#!/bin/sh' "echo \"$stubName \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/$stubName"
done
# ipcalc --no-decorate --network|--netmask <address/prefix>, as gnu-ipcalc answers it
printf '%s\n' '#!/bin/sh' 'exec python3 -I -c "import ipaddress, sys ; net = ipaddress.ip_interface(sys.argv[2]).network ; print(net.network_address if sys.argv[1] == \"--network\" else net.netmask)" "$2" "$3"' > "$checkRoot/bin/ipcalc"
printf '%s\n' '#!/bin/sh' "echo \"ipfw \$*\" >> \"$checkRoot/calls.log\"" "[ \"\$1 \$2\" != 'list 509' ] || [ -f \"$checkRoot/rule-loaded\" ]" > "$checkRoot/bin/ipfw"
# the python the machine installs is the host's own here
printf '%s\n' '#!/bin/sh' 'exec python3 "$@"' > "$checkRoot/bin/python3.12"
chmod +x "$checkRoot/bin/python3.12"
# openvpn --genkey tls-crypt <file>: a fresh stand-in key on every call
printf '%s\n' '#!/bin/sh' "echo \"openvpn \$*\" >> \"$checkRoot/calls.log\"" 'printf "%s\n" "-----BEGIN OpenVPN Static key V1-----" "stand-in $$" "-----END OpenVPN Static key V1-----" > "$3"' > "$checkRoot/bin/openvpn"
chmod +x "$checkRoot/bin"/*
failCount=0

check() {
	if ( eval "$2" ) ; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		failCount=$(( failCount + 1 ))
	fi
}

runFragment() {
	fragmentName="$1"
	shift
	: > "$checkRoot/calls.log"
	{
		echo "( set -e ; eval \"\$( cat << 'BLK_CHECK'"
		sed "s|/usr/local/etc/|$checkRoot/etc/|g" "$machineRoot/host/install/machine-mvpn.$fragmentName.txt"
		echo
		echo 'BLK_CHECK'
		echo ')" )'
	} | env -i PATH="$checkRoot/bin:$PATH" MDCI_FILES_PATH="$machineRoot/data" "$@" bash > "$checkRoot/run.out" 2>&1
}

newHost() {
	rm -rf "$checkRoot/etc"
	mkdir -p "$checkRoot/etc/rc.d"
}

vpnDir="$checkRoot/etc/openvpn"
vpnWords="MVPN_OPENVPN=yes MVPN_NAME=vpn.example.test MVPN_SSH_PORT=2222 MVPN_RADIUS_SECRET=stand-in-secret MVPN_OPENVPN_UDP_PORT=1194 MVPN_OPENVPN_TCP_PORT=8443 MVPN_POOL_IPV4_OPENVPN_UDP=10.3.0.0/16 MVPN_POOL_IPV6_OPENVPN_UDP=fd00:3::/80 MVPN_POOL_IPV4_OPENVPN_TCP=10.4.0.0/16 MVPN_POOL_IPV6_OPENVPN_TCP=fd00:4::/80"

# words with one name replaced
wordsWith() {
	printf '%s\n' $vpnWords | grep -v "^${1%%=*}="
	printf '%s\n' "$1"
}

newHost
check "with OpenVPN off the fragment does nothing" 'runFragment 1.openvpn MVPN_OPENVPN=no && [ ! -s "$checkRoot/calls.log" ] && [ ! -e "$checkRoot/etc/openvpn" ] && [ ! -e "$checkRoot/etc/mvpn" ]'

for inputName in MVPN_NAME MVPN_RADIUS_SECRET MVPN_OPENVPN_UDP_PORT MVPN_OPENVPN_TCP_PORT MVPN_POOL_IPV4_OPENVPN_UDP MVPN_POOL_IPV6_OPENVPN_UDP MVPN_POOL_IPV4_OPENVPN_TCP MVPN_POOL_IPV6_OPENVPN_TCP ; do
	check "$inputName unset stops the fragment, names it and writes nothing" 'newHost && ! runFragment 1.openvpn $( printf "%s\n" $vpnWords | grep -v "^$inputName=" ) && grep -q "ERROR: .*$inputName" "$checkRoot/run.out" && [ ! -e "$checkRoot/etc/openvpn" ]'
done
for badWord in 'MVPN_NAME=vpn;id' 'MVPN_NAME=a/b' 'MVPN_RADIUS_SECRET=with"quote' 'MVPN_RADIUS_SECRET=back\slash' 'MVPN_OPENVPN_UDP_PORT=udp' 'MVPN_OPENVPN_UDP_PORT=0' 'MVPN_OPENVPN_UDP_PORT=70000' 'MVPN_OPENVPN_TCP_PORT=443' 'MVPN_OPENVPN_TCP_PORT=80' 'MVPN_OPENVPN_TCP_PORT=2222' 'MVPN_POOL_IPV4_OPENVPN_UDP=10.3.0.0' 'MVPN_POOL_IPV4_OPENVPN_UDP=10.0.0.0/8' 'MVPN_POOL_IPV6_OPENVPN_TCP=fd00:4::/48' 'MVPN_POOL_IPV6_OPENVPN_UDP=fd00:3::/96' 'MVPN_POOL_IPV6_OPENVPN_TCP=fd00:4::/124' 'MVPN_POOL_IPV6_OPENVPN_TCP=fd00:4::' 'MVPN_POOL_IPV4_OPENVPN_TCP=10.3.0.0/16' 'MVPN_POOL_IPV6_OPENVPN_TCP=fd00:3::/80' 'MVPN_POOL_IPV4_OPENVPN_TCP=10.3.128.0/17' 'MVPN_POOL_IPV4_OPENVPN_TCP=10.3.7.9/16' 'MVPN_POOL_IPV6_OPENVPN_TCP=fd00:3::1:0/112' 'MVPN_POOL_IPV6_OPENVPN_TCP=FD00:3:0:0:0::/80' ; do
	check "a value that may not reach a config stops the fragment and writes nothing: $badWord" 'newHost && ! runFragment 1.openvpn $( wordsWith "$badWord" ) && grep -q "ERROR: .*${badWord%%=*}" "$checkRoot/run.out" && [ ! -e "$checkRoot/etc/openvpn" ]'
done

newHost
check "the fragment installs a server" 'runFragment 1.openvpn $vpnWords'
check "the CA signs the server certificate, which serves as a server" 'openssl verify -CAfile "$vpnDir/pki/ca.crt" "$vpnDir/pki/server.crt" > /dev/null 2>&1 && openssl x509 -in "$vpnDir/pki/server.crt" -noout -text | grep -q "TLS Web Server Authentication"'
check "the private keys are closed to all but root" 'for closedFile in pki/ca.key pki/server.key pki/tls-crypt.key ; do [ "$( ls -l "$vpnDir/$closedFile" | cut -c1-10 )" = "-rw-------" ] || exit 1 ; done'
check "both instances drop root" 'for confFile in server.conf openvpn_tcp.conf ; do grep -q -x "user openvpn" "$vpnDir/$confFile" && grep -q -x "group openvpn" "$vpnDir/$confFile" || exit 1 ; done'
# with DCO on, a FreeBSD server refuses every client; the fault is of the server, so no client profile says it
check "both instances turn DCO off, and the client profile does not" 'for confFile in server.conf openvpn_tcp.conf ; do grep -q -x "disable-dco" "$vpnDir/$confFile" || exit 1 ; done ; ! grep -q "disable-dco" "$machineRoot/data/vpnmanager-app/vpnmanager/domain/openvpn_service.py"'
check "the group of the server reads the password check and the RADIUS secret, and owns its run folder" '[ "$( ls -l "$vpnDir/auth-radius.sh" | cut -c1-10 )" = "-rwxr-x---" ] && [ "$( ls -l "$vpnDir/radius.secret" | cut -c1-10 )" = "-rw-r-----" ] && grep -q -x "chgrp openvpn $vpnDir/radius.secret $vpnDir/auth-radius.sh" "$checkRoot/calls.log" && grep -q -x "chown openvpn $vpnDir/run" "$checkRoot/calls.log"'
check "the RADIUS secret file holds the secret of the host" '[ "$( < "$vpnDir/radius.secret" )" = stand-in-secret ]'
check "the UDP instance has its port, pools, client folder and management socket" 'for confLine in "proto udp" "port 1194" "server 10.3.0.0 255.255.0.0" "server-ipv6 fd00:3::/80" "client-config-dir /usr/local/etc/openvpn/ccd-udp" "management /usr/local/etc/openvpn/run/mgmt-udp.sock unix" "explicit-exit-notify 1" "ccd-exclusive" "verify-client-cert none" "tls-crypt /usr/local/etc/openvpn/pki/tls-crypt.key" ; do grep -q -x -F "$confLine" "$vpnDir/server.conf" || exit 1 ; done'
check "the TCP instance has its own of each, and no UDP exit notice" 'for confLine in "proto tcp" "port 8443" "server 10.4.0.0 255.255.0.0" "server-ipv6 fd00:4::/80" "client-config-dir /usr/local/etc/openvpn/ccd-tcp" "management /usr/local/etc/openvpn/run/mgmt-tcp.sock unix" "ccd-exclusive" ; do grep -q -x -F "$confLine" "$vpnDir/openvpn_tcp.conf" || exit 1 ; done ; ! grep -q explicit-exit-notify "$vpnDir/openvpn_tcp.conf"'
check "no placeholder is left" '! grep -q "@[A-Z0-9_]*@" "$vpnDir/server.conf" "$vpnDir/openvpn_tcp.conf"'
check "rc is told both instances" 'for rcLine in "sysrc openvpn_enable=YES" "sysrc openvpn_configfile=$vpnDir/server.conf" "sysrc openvpn_tcp_enable=YES" "sysrc openvpn_tcp_configfile=$vpnDir/openvpn_tcp.conf" ; do grep -q -x -F "$rcLine" "$checkRoot/calls.log" || exit 1 ; done ; [ -L "$checkRoot/etc/rc.d/openvpn_tcp" ]'
check "monit watches both instances" 'grep -q "check process openvpn with" "$checkRoot/etc/monitrc-mvpn-openvpn.conf" && grep -q "check process openvpn_tcp with" "$checkRoot/etc/monitrc-mvpn-openvpn.conf"'
cksum "$vpnDir/pki/ca.key" "$vpnDir/pki/ca.crt" "$vpnDir/pki/server.key" "$vpnDir/pki/server.crt" "$vpnDir/pki/tls-crypt.key" > "$checkRoot/first.pki" 2> /dev/null || :
check "a second deploy keeps the CA, the server certificate and the keys" 'runFragment 1.openvpn $vpnWords && [ "$( cksum "$vpnDir/pki/ca.key" "$vpnDir/pki/ca.crt" "$vpnDir/pki/server.key" "$vpnDir/pki/server.crt" "$vpnDir/pki/tls-crypt.key" )" = "$( < "$checkRoot/first.pki" )" ]'
check "a server certificate of another CA is made again" 'openssl req -x509 -newkey rsa:2048 -days 1 -nodes -keyout "$checkRoot/other.key" -out "$vpnDir/pki/ca.crt" -subj /CN=other > /dev/null 2>&1 && cp "$checkRoot/other.key" "$vpnDir/pki/ca.key" && runFragment 1.openvpn $vpnWords && openssl verify -CAfile "$vpnDir/pki/ca.crt" "$vpnDir/pki/server.crt" > /dev/null 2>&1'

# the firewall rule file, sourced as the firewall script sources it
ruleCalls() {
	sed "s|/usr/local/etc/|$checkRoot/etc/|g" "$machineRoot/data/ipfw.d/ipfw-mvpn-openvpn.sh" > "$checkRoot/rule.sh"
	fwcmd=echo sh -c '. "$1"' sh "$checkRoot/rule.sh"
}
check "the rule file admits both ports and both IPv6 pools" '[ "$( ruleCalls )" = "add 313 allow ip6 from any to fd00:3::/80
add 314 allow ip6 from any to fd00:4::/80
add 509 allow udp from any to me 1194 keep-state
add 510 allow tcp from any to me 8443 keep-state" ]'
check "with no settings file the rule file adds nothing" '[ -f "$machineRoot/data/ipfw.d/ipfw-mvpn-openvpn.sh" ] && rm -f "$checkRoot/etc/mvpn/openvpn.conf" && [ -z "$( ruleCalls )" ]'
check "the firewall script gives both pools their NAT row" 'for poolName in Udp Tcp ; do grep -q "mvpnOpenvpn${poolName}PoolIpv4:-.*skipto 900" "$machineRoot/data/mvpn-machine/ipfw.rules" || exit 1 ; done'

# the password check, with radclient replaced
printf '%s\n' '#!/bin/sh' "echo \"radclient \$*\" >> \"$checkRoot/radclient.log\"" "cat >> \"$checkRoot/radclient.in\"" '[ -f "'"$checkRoot"'/radius-rejects" ] && exit 1' 'exit 0' > "$checkRoot/bin/radclient"
printf '%s\n' '#!/bin/sh' ':' > "$checkRoot/bin/logger"
chmod +x "$checkRoot/bin/radclient" "$checkRoot/bin/logger"
runAuth() {
	: > "$checkRoot/radclient.log"
	: > "$checkRoot/radclient.in"
	printf '%s\n' "$1" "$2" > "$checkRoot/auth.in"
	sed "s|/usr/local/etc/|$checkRoot/etc/|g" "$machineRoot/data/mvpn-openvpn/auth-radius" > "$checkRoot/auth.sh"
	env -i PATH="$checkRoot/bin:$PATH" sh "$checkRoot/auth.sh" "$checkRoot/auth.in"
}
check "a login RADIUS accepts passes, the secret read from its file and never given as a word" 'runAuth alice-phone "pass word" && grep -q -x "User-Name=\"alice-phone\"" "$checkRoot/radclient.in" && grep -q -x "User-Password=\"pass word\"" "$checkRoot/radclient.in" && grep -q -F -- "-S $vpnDir/radius.secret" "$checkRoot/radclient.log" && ! grep -q stand-in-secret "$checkRoot/radclient.log"'
check "a login RADIUS rejects is refused" ': > "$checkRoot/radius-rejects" && ! runAuth alice-phone secret && grep -q radclient "$checkRoot/radclient.log" ; rejectStatus=$? ; rm -f "$checkRoot/radius-rejects" ; [ "$rejectStatus" = 0 ]'
for badLogin in 'alice phone' 'alice"' 'alice\' '' ; do
	check "a login name that could add to the request never reaches RADIUS: [$badLogin]" '[ -f "$machineRoot/data/mvpn-openvpn/auth-radius" ] && ! runAuth "$badLogin" secret && [ ! -s "$checkRoot/radclient.log" ]'
done
for badPassword in 'a"b' 'a\b' '' ; do
	check "a password that could add to the request never reaches RADIUS: [$badPassword]" '[ -f "$machineRoot/data/mvpn-openvpn/auth-radius" ] && ! runAuth alice-phone "$badPassword" && [ ! -s "$checkRoot/radclient.log" ]'
done
check "with a control file the check answers later, in that file" 'printf "%s\n" alice-phone secret > "$checkRoot/auth.in" && { env -i PATH="$checkRoot/bin:$PATH" auth_control_file="$checkRoot/control" sh "$checkRoot/auth.sh" "$checkRoot/auth.in" ; [ $? = 2 ] ; } && { waitCount=0 ; while [ ! -s "$checkRoot/control" ] && [ $waitCount -lt 50 ] ; do sleep 0.1 ; waitCount=$(( waitCount + 1 )) ; done ; [ "$( < "$checkRoot/control" )" = 1 ] ; }'
check "an IPv6 pool of /95, the narrowest that holds a login, is taken" 'runFragment 1.openvpn $( wordsWith MVPN_POOL_IPV6_OPENVPN_UDP=fd00:3::/95 )'

# the application, detector and restart fragments
appWords="$vpnWords MVPN_JWKS=portal-keys-1 MVPN_IKEV2=no MVPN_WIREGUARD=no MVPN_AMNEZIAWG=no MVPN_SSTP=no"
mkdir -p "$checkRoot/etc/raddb" "$checkRoot/etc/wireguard" "$vpnDir/pki" "$vpnDir/run" "$vpnDir/ccd-udp" "$vpnDir/ccd-tcp"
: > "$checkRoot/etc/raddb/users"
: > "$checkRoot/etc/wireguard/wg0.conf"
for badNet in office.example.test 198.51.100.0/33 300.1.1.0/24 2001:db8::/129 '198.51.100.0/24 10.1' 192.0.2.5/24 01.2.3.4 fd00: ; do
	check "a listed network that is no CIDR stops the application fragment: $badNet" '! runFragment 2.app $appWords "MVPN_DIRECT_NETWORKS=$badNet" && grep -q "ERROR: MVPN_DIRECT_NETWORKS: " "$checkRoot/run.out" && [ ! -e "$checkRoot/etc/vpnmanager" ]'
done
check "listed IPv4 and IPv6 networks and single addresses are taken" 'runFragment 2.app $appWords "MVPN_DIRECT_NETWORKS=198.51.100.0/24 203.0.113.7 2001:db8:5::/48 2001:db8::1 ::ffff:192.0.2.0/120"'
check "a narrow pool left over for a protocol that is off does not stop the application fragment" 'runFragment 2.app $appWords MVPN_POOL_IPV6_WIREGUARD=fd00:2::/112'
check "the application environment names the OpenVPN server" 'runFragment 2.app $appWords && for envLine in OPENVPN_ENABLED=true OPENVPN_SERVER_HOST=vpn.example.test OPENVPN_UDP_PORT=1194 OPENVPN_TCP_PORT=8443 OPENVPN_CA_PATH=$vpnDir/pki/ca.crt OPENVPN_TLS_CRYPT_PATH=$vpnDir/pki/tls-crypt.key OPENVPN_UDP_CCD_PATH=$vpnDir/ccd-udp OPENVPN_TCP_CCD_PATH=$vpnDir/ccd-tcp OPENVPN_UDP_MANAGEMENT_PATH=$vpnDir/run/mgmt-udp.sock OPENVPN_TCP_MANAGEMENT_PATH=$vpnDir/run/mgmt-tcp.sock OPENVPN_UDP_VPN_POOL_IPV4=10.3.0.0/16 OPENVPN_UDP_VPN_POOL_IPV6=fd00:3::/80 OPENVPN_TCP_VPN_POOL_IPV4=10.4.0.0/16 OPENVPN_TCP_VPN_POOL_IPV6=fd00:4::/80 ; do grep -q -x -F "export MVPN_${envLine%%=*}=$( printf "\047%s\047" "${envLine#*=}" )" "$checkRoot/etc/vpnmanager/.env" || exit 1 ; done'
check "the service group reads the tls-crypt key and writes the client folders, and gets no private key" '[ "$( ls -l "$vpnDir/pki/tls-crypt.key" | cut -c1-10 )" = "-rw-r-----" ] && [ "$( ls -ld "$vpnDir/ccd-udp" | cut -c1-10 )" = "dr-xrwx---" ] && [ "$( ls -ld "$vpnDir/ccd-tcp" | cut -c1-10 )" = "dr-xrwx---" ] && grep -q -x "chown openvpn:mvpn $vpnDir/ccd-udp $vpnDir/ccd-tcp" "$checkRoot/calls.log" && [ "$( ls -l "$vpnDir/pki/ca.key" | cut -c1-10 )" = "-rw-------" ] && [ "$( ls -l "$vpnDir/pki/server.key" | cut -c1-10 )" = "-rw-------" ] && ! grep -q -E "chgrp .*(ca|server)\.key|chgrp -R mvpn $vpnDir(/pki)?$" "$checkRoot/calls.log"'
printf '%s\n' '#!/bin/sh' "echo \"service \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/service"
restartCalls() {
	sed "s|/usr/local/sbin/|$checkRoot/bin/|g" "$machineRoot/host/install/machine-mvpn.4.restart.txt" > "$checkRoot/restart.sh"
	printf '%s\n' '#!/bin/sh' ':' > "$checkRoot/bin/vpnmanager-upgrade"
	chmod +x "$checkRoot/bin/vpnmanager-upgrade"
	: > "$checkRoot/calls.log"
	env -i PATH="$checkRoot/bin:$PATH" MVPN_IKEV2=no MVPN_WIREGUARD=no MVPN_AMNEZIAWG=no MVPN_OPENVPN="$1" bash -e "$checkRoot/restart.sh"
}
check "a running firewall with no OpenVPN rule is loaded again" 'rm -f "$checkRoot/rule-loaded" && restartCalls yes && grep -q -x "service ipfw restart" "$checkRoot/calls.log"'
check "and one that has the rule is left alone" ': > "$checkRoot/rule-loaded" && restartCalls yes && ! grep -q "service ipfw" "$checkRoot/calls.log"'
check "the restart restarts both instances" 'restartCalls yes && grep -q -x "service openvpn restart" "$checkRoot/calls.log" && grep -q -x "service openvpn_tcp restart" "$checkRoot/calls.log"'
check "and neither with OpenVPN off" 'restartCalls no && ! grep -q openvpn "$checkRoot/calls.log"'

check "the detector watches both pools" 'grep -q "MVPN_POOL_IPV4_OPENVPN_UDP" "$machineRoot/host/install/machine-mvpn.3.detector.txt" && grep -q "MVPN_POOL_IPV4_OPENVPN_TCP" "$machineRoot/host/install/machine-mvpn.3.detector.txt"'
# OpenVPN switched off on a host that served it
offHost() {
	newHost
	mkdir -p "$checkRoot/etc/raddb"
	runFragment 1.openvpn $vpnWords
	printf '%s\n' 'alice-phone Cleartext-Password := "x"' > "$checkRoot/etc/raddb/users"
}
check "switched off, both instances are disabled, stopped and out of monit and the firewall" 'offHost && runFragment 1.openvpn MVPN_OPENVPN=no MVPN_IKEV2=no && grep -q -x "sysrc openvpn_enable=NO openvpn_tcp_enable=NO" "$checkRoot/calls.log" && grep -q -x "service openvpn onestop" "$checkRoot/calls.log" && grep -q -x "service openvpn_tcp onestop" "$checkRoot/calls.log" && grep -q -x "ipfw -q delete 313 314 509 510 698 699" "$checkRoot/calls.log" && [ ! -e "$checkRoot/etc/monitrc-mvpn-openvpn.conf" ] && [ ! -e "$checkRoot/etc/mvpn/openvpn.conf" ] && [ ! -e "$vpnDir/radius.secret" ] && [ ! -e "$checkRoot/etc/rc.d/openvpn_tcp" ]'
check "with IPsec off too, the RADIUS users file is emptied, and the CA is kept" '[ ! -s "$checkRoot/etc/raddb/users" ] && [ -s "$vpnDir/pki/ca.key" ]'
check "with IPsec on, the users file is left to the manager" 'offHost && runFragment 1.openvpn MVPN_OPENVPN=no MVPN_IKEV2=yes && [ -s "$checkRoot/etc/raddb/users" ]'
check "a leftover MVPN_IKEV1=yes does not count as IPsec on" 'offHost && runFragment 1.openvpn MVPN_OPENVPN=no MVPN_IKEV2=no MVPN_IKEV1=yes && [ ! -s "$checkRoot/etc/raddb/users" ]'

# the detector copies what the pools of both instances send
newHost
runFragment 1.openvpn $vpnWords
mkdir -p "$checkRoot/etc/mvpn"
printf 'x=1\n' > "$checkRoot/etc/mvpn/detector.conf"
sed "s|/usr/local/etc/|$checkRoot/etc/|g" "$machineRoot/data/ipfw.d/ipfw-mvpn-detector.sh" > "$checkRoot/detector.sh"
check "the detector rules copy and drop back the traffic of both OpenVPN pools" '[ "$( fwcmd=echo sh -c ". \"\$1\"" sh "$checkRoot/detector.sh" | grep "^add 98 " )" = "add 98 tee 4700 ip from 10.3.0.0/16 to any in recv tun*
add 98 tee 4700 ip from 10.4.0.0/16 to any in recv tun*
add 98 deny ip from 10.3.0.0/16 to any diverted-loopback
add 98 deny ip from 10.4.0.0/16 to any diverted-loopback" ]'

check "the machine runs the fragment before the application and ships the server files" 'grep -q -F "image-install:exec-update-before:host/install/machine-mvpn.1.openvpn.txt" "$machineRoot/project.inf" && grep -q -F "image-prepare:sync-source-files:.:data/mvpn-openvpn:mvpn-openvpn" "$machineRoot/project.inf" && grep -q -F "image-install:deploy-sync-files:mvpn-openvpn:/usr/local/mdci-files/mvpn-openvpn" "$machineRoot/project.inf"'

echo "$failCount failed"
[ "$failCount" = 0 ]
