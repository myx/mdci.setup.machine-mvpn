#!/usr/bin/env bash
#
# One portal project gives its public keys and its addresses to every node that
# requires it, as the deploy client project of a namespace gives the mdci key.
# The fixtures are indexed by myx.distro's own BuildSingleIndex.awk, and the
# variables of a node are the ones its deploy script would export.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
indexProgram="${MDLT_ORIGIN:?}/myx/myx.distro-system/sh-lib/system-context/BuildSingleIndex.awk"
variableLib="$MDLT_ORIGIN/myx/myx.distro-source/sh-lib/DistroSource.ProjectContextVariables.include"
[ -f "$indexProgram" ] && [ -f "$variableLib" ] || { echo 'FAIL no index program or variable reader to check with' ; exit 1 ; }
checkRoot="$( mktemp -d "$machineRoot/sh-test/MvpnMachinePortalKeysCheck.XXXXXX" )"
trap 'rm -rf -- "$checkRoot"' EXIT
failCount=0

check() {
	if eval "$2" ; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		failCount=$(( failCount + 1 ))
	fi
}

# $1 project, $2 what it requires, separated by spaces, the rest its Provides values
fixProject(){
	local projectName="$1" requireName="$2" ; shift 2
	mkdir -p "$checkRoot/source/$projectName"
	{
		echo "Name: ${projectName##*/}"
		printf '%s\n' 'Requires: \' "	$requireName \\" '' 'Provides: \'
		[ "$#" = 0 ] || printf '\t%s \\\n' "$@"
		echo
	} > "$checkRoot/source/$projectName/project.inf"
}

mkdir -p "$checkRoot/source/myx/mdci-packages-myx/setup.machine-mvpn" "$checkRoot/source/fx/portal/keys"
cp "$machineRoot/project.inf" "$checkRoot/source/myx/mdci-packages-myx/setup.machine-mvpn/project.inf"
printf '%s\n' '{"keys": [' '  {"kty": "EC", "crv": "P-256", "kid": "portal-one", "x": "eHg", "y": "eXk"}' ']}' > "$checkRoot/source/fx/portal/keys/portal.jwks.json"
fixProject fx/portal '' \
	image-install:context-variable:MVPN_JWKS:import:.:keys/portal.jwks.json \
	image-install:context-variable:MVPN_PORTAL_ADDRESSES:ensure:203.0.113.7 \
	image-install:context-variable:MVPN_PORTAL_ADDRESSES:ensure:2001:db8::7
fixProject fx/node-a 'fx/portal standard/setup.machine-mvpn'
fixProject fx/node-b 'fx/portal standard/setup.machine-mvpn'
fixProject fx/node-alone standard/setup.machine-mvpn

( cd "$checkRoot/source" && find . -name project.inf | sed -e 's|^\./||' -e 's|/project.inf$||' | sort ) \
| awk -v source="$checkRoot/source" -f "$indexProgram" > "$checkRoot/index.txt" 2> "$checkRoot/index.err"

# $1 project, $2 variable: its value in the deploy script of that project
nodeValue(){
	(
		set +eu
		MMDAPP="$checkRoot" ; MDSC_SOURCE="$checkRoot/source" ; MDSC_PRJ_NAME="$1" ; MDSC_DETAIL=
		# the rows of one project, each with the project of its sequence that declares it
		DistroSystemContext(){
			local wantProject="$2" ; shift 2
			awk -v wantProject="$wantProject" -f "$machineRoot/sh-test/MvpnMachinePortalKeysRows.awk" "$checkRoot/index.txt" | "$@"
		}
		. "$variableLib"
		eval "$( DistroSourceProjectContextVariables --install --export 2> "$checkRoot/variables.err" )"
		eval "printf '%s' \"\${$2-<unset>}\""
	)
}

portalKeys="$( < "$checkRoot/source/fx/portal/keys/portal.jwks.json" )"
for nodeName in node-a node-b ; do
	check "$nodeName gets the portal keys of the portal project, byte for byte" '[ "$( nodeValue "fx/$nodeName" MVPN_JWKS )" = "$portalKeys" ]'
	check "$nodeName gets both portal addresses" '[ "$( echo $( nodeValue "fx/$nodeName" MVPN_PORTAL_ADDRESSES ) )" = "203.0.113.7 2001:db8::7" ]'
done
check "the machine package is read into a node: its default of the uplink arrives" '[ "$( nodeValue fx/node-alone MVPN_WAN_INTERFACE )" = wan ]'
check "a node that requires no portal project gets no keys and no address" '[ "$( nodeValue fx/node-alone MVPN_JWKS )$( nodeValue fx/node-alone MVPN_PORTAL_ADDRESSES )" = "<unset><unset>" ]'

echo "$failCount failed"
[ "$failCount" = 0 ]
