#!/usr/bin/env bash
#
# The certbot fragment and the host command mvpn-reload, run with /usr/local/etc
# moved into the check folder and the host commands as stubs.
# The stub folder stands before the PATH of the caller: a command that no stub
# names runs as the host has it.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
[ -f "$machineRoot/host/install/machine-mvpn.1.certbot.txt" ] || { echo 'FAIL no certbot fragment to check' ; exit 1 ; }
[ -f "$machineRoot/data/os-commands/mvpn-reload" ] || { echo 'FAIL no mvpn-reload command to check' ; exit 1 ; }
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachineCertCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
mkdir -p "$checkRoot/bin" "$checkRoot/etc/mvpn" "$checkRoot/etc/periodic/daily" "$checkRoot/etc/letsencrypt/live/vpn.example.test" "$checkRoot/etc/swanctl/private" "$checkRoot/etc/swanctl/x509" "$checkRoot/etc/swanctl/x509ca"
for stubName in certbot service swanctl ; do
	printf '%s\n' '#!/bin/sh' "echo \"$stubName \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/$stubName"
done
sed -e "s|/usr/local/etc/|$checkRoot/etc/|g" "$machineRoot/data/os-commands/mvpn-reload" > "$checkRoot/bin/mvpn-reload"
printf '%s\n' '#!/bin/sh' "echo \"mvpn-cert \$*\" >> \"$checkRoot/calls.log\"" > "$checkRoot/bin/mvpn-cert"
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

runReload() {
	PATH="$checkRoot/bin:$PATH" "$checkRoot/bin/mvpn-reload" > "$checkRoot/run.out" 2>&1
}

runCertbot() {
	: > "$checkRoot/calls.log"
	{
		echo "( set -e ; eval \"\$( cat << 'BLK_CHECK'"
		sed -e "s|/usr/local/etc/|$checkRoot/etc/|g" -e "s|/usr/local/sbin/|$checkRoot/bin/|g" "$machineRoot/host/install/machine-mvpn.1.certbot.txt"
		echo
		echo 'BLK_CHECK'
		echo ')" )'
	} | env -i PATH="$checkRoot/bin:$PATH" "$@" bash > "$checkRoot/run.out" 2>&1
}

printf '%s\n' 'mvpnName=vpn.example.test' > "$checkRoot/etc/mvpn/machine.conf"

check "mvpn-reload with no key from certbot stops and says so" '! runReload && grep -q "ERROR: certbot holds no key for vpn.example.test" "$checkRoot/run.out"'

printf '%s\n' 'key' > "$checkRoot/etc/letsencrypt/live/vpn.example.test/privkey.pem"
printf '%s\n' '-----BEGIN CERTIFICATE-----' 'leaf' '-----END CERTIFICATE-----' '-----BEGIN CERTIFICATE-----' 'issuer' '-----END CERTIFICATE-----' > "$checkRoot/etc/letsencrypt/live/vpn.example.test/fullchain.pem"
printf '%s\n' 'stale' > "$checkRoot/etc/swanctl/x509/cert-99"
: > "$checkRoot/calls.log"
check "mvpn-reload reloads nginx, then hands the two files of certbot to mvpn-cert" 'runReload && [ "$( < "$checkRoot/calls.log" )" = "service nginx status
service nginx reload
mvpn-cert $checkRoot/etc/letsencrypt/live/vpn.example.test/privkey.pem $checkRoot/etc/letsencrypt/live/vpn.example.test/fullchain.pem" ]'

# from here on the command of the feature does the work
sed -e "s|/usr/local/etc/|$checkRoot/etc/|g" -e "s|^PATH=|PATH=$checkRoot/bin:|" "$machineRoot/../setup.feature-mvpn/data/os-commands/mvpn-cert" > "$checkRoot/bin/mvpn-cert"
cp "$machineRoot/../setup.feature-mvpn/data/os-commands/mvpn-cert.awk" "$checkRoot/bin/"
: > "$checkRoot/calls.log"
check "mvpn-reload on a host with no swanctl.conf reloads nginx only" 'runReload && [ "$( < "$checkRoot/calls.log" )" = "service nginx status
service nginx reload" ] && [ -f "$checkRoot/etc/swanctl/x509/cert-99" ]'

sed -e "s|@MVPN_NAME@|vpn.example.test|g" -e "s|@MVPN_IPV4@|192.0.2.1|g" -e "s|@MVPN_IPV6@|2001:db8::1|g" "$machineRoot/../setup.feature-mvpn/data/mvpn-swanctl/swanctl.head.conf" "$machineRoot/../setup.feature-mvpn/data/mvpn-swanctl/swanctl.ikev2.conf" "$machineRoot/../setup.feature-mvpn/data/mvpn-swanctl/swanctl.tail.conf" > "$checkRoot/etc/swanctl/swanctl.conf"
: > "$checkRoot/calls.log"
check "mvpn-reload on a host with swanctl.conf ends well" 'runReload'
check "the chain is split into one file a certificate, and the stale one is gone" '[ "$( ls "$checkRoot/etc/swanctl/x509" | tr "\n" " " )" = "cert-01 cert-02 " ] && [ "$( sed -n 2p "$checkRoot/etc/swanctl/x509/cert-01" )" = leaf ] && [ "$( sed -n 2p "$checkRoot/etc/swanctl/x509/cert-02" )" = issuer ]'
check "every certs line names both files, and none keeps the placeholder" '[ "$( grep -c "^            certs = cert-01,cert-02$" "$checkRoot/etc/swanctl/swanctl.conf" )" = 4 ] && ! grep -q "cert-placeholder" "$checkRoot/etc/swanctl/swanctl.conf"'
check "the key is linked for strongSwan and no scratch file is left" '[ "$( readlink "$checkRoot/etc/swanctl/private/privkey.pem" )" = "$checkRoot/etc/letsencrypt/live/vpn.example.test/privkey.pem" ] && [ "$( ls "$checkRoot/etc/swanctl" | tr "\n" " " )" = "private swanctl.conf x509 x509ca " ]'
check "nginx and strongSwan are reloaded" 'grep -q -x "service nginx reload" "$checkRoot/calls.log" && grep -q -x "swanctl --flush-certs" "$checkRoot/calls.log" && grep -q -x "service strongswan reload" "$checkRoot/calls.log"'
check "a second run changes nothing in swanctl.conf" 'cp "$checkRoot/etc/swanctl/swanctl.conf" "$checkRoot/first.conf" && runReload && cmp -s "$checkRoot/first.conf" "$checkRoot/etc/swanctl/swanctl.conf"'

cp "$checkRoot/bin/service" "$checkRoot/service.kept"
printf '%s\n' '[ "$*" != "strongswan reload" ]' >> "$checkRoot/bin/service"
: > "$checkRoot/calls.log"
check "a strongSwan that fails to reload fails mvpn-reload, with nginx reloaded" '! runReload && grep -q -x "service nginx reload" "$checkRoot/calls.log"'
cp "$checkRoot/service.kept" "$checkRoot/bin/service"

for inputName in MVPN_NAME MVPN_ACME_EMAIL ; do
	check "the certbot fragment without $inputName stops and names it" '! runCertbot $( printf "%s\n" MVPN_NAME=vpn.example.test MVPN_ACME_EMAIL=acme@example.test | grep -v "^$inputName=" ) && grep -q "ERROR: $inputName is not set" "$checkRoot/run.out" && [ ! -s "$checkRoot/calls.log" ]'
done
printf '%s\n' 'old-ca' > "$checkRoot/etc/swanctl/x509ca/chain.pem"
check "the certbot fragment with both installs" 'runCertbot MVPN_NAME=vpn.example.test MVPN_ACME_EMAIL=acme@example.test'
check "it asks for one certificate over the three names" 'grep -q -x "certbot certonly --standalone --preferred-challenges http --agree-tos --key-type rsa -m acme@example.test --expand -d vpn.example.test -d ip4.vpn.example.test -d ip6.vpn.example.test -n" "$checkRoot/calls.log"'
check "the daily renewal and its reload hook are in place and runnable" '[ "$( < "$checkRoot/etc/periodic/daily/certbot" )" = "#!/bin/sh
certbot renew" ] && [ -x "$checkRoot/etc/periodic/daily/certbot" ] && [ "$( sed -n 2p "$checkRoot/etc/letsencrypt/renewal-hooks/post/reload" )" = "$checkRoot/bin/mvpn-reload" ] && [ -x "$checkRoot/etc/letsencrypt/renewal-hooks/post/reload" ]'
check "the CA folder of strongSwan is emptied and the reload ran" '[ -z "$( ls -A "$checkRoot/etc/swanctl/x509ca" )" ] && grep -q -x "service strongswan reload" "$checkRoot/calls.log"'

check "the machine runs the certbot fragment after the host fragment and installs certbot" '[ "$( sed -n "s/^.*image-install:exec-update-before:host\/install\/machine-mvpn\.\([0-9a-z.]*\)\.txt.*$/\1/p" "$machineRoot/project.inf" | grep -n -x "1.certbot" | cut -d: -f1 )" -gt 1 ] && grep -q -F "image-install:context-variable:OS_PACKAGES:insert:py312-certbot" "$machineRoot/project.inf"'
check "the host fragment writes the server name the reload reads" 'grep -q -F "\"mvpnName=\$MVPN_NAME\"" "$machineRoot/host/install/machine-mvpn.0.host.txt"'

echo "$failCount failed"
[ "$failCount" = 0 ]
