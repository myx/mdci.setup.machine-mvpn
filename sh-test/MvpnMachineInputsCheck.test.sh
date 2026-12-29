#!/usr/bin/env bash
#
# Every MVPN_ name a machine fragment reads is in a loud guard of the machine or
# the feature, has a default in a project.inf, or is listed here as may-be-empty.
# A loud guard is a for list at the start of a line, a test of the form
# [ -n "${NAME:-}" ] || { echo "ERROR, or a case over "${NAME:-}".

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
featureRoot="$( cd "$machineRoot/../setup.feature-mvpn" && pwd )"
ls "$machineRoot"/host/install/machine-mvpn.*.txt > /dev/null 2>&1 || { echo 'FAIL no fragment to check' ; exit 1 ; }
failCount=0

check() {
	if eval "$2" ; then
		echo "ok   $1"
	else
		echo "FAIL $1"
		failCount=$(( failCount + 1 ))
	fi
}

# a machine with no entry nodes behind it has no transit pool, a server with no network of its own has no direct
# network, and a detector with no Slack token reports nowhere
mayBeEmpty="MVPN_AMNEZIAWG_TRANSIT_POOLS MVPN_DIRECT_NETWORKS MVPN_DETECTOR_SLACK_TOKEN MVPN_DETECTOR_SLACK_CHANNEL"

guardedNames=" $( {
	sed -n 's/^for [A-Za-z]* in \(.*\) ; do$/\1/p' "$featureRoot"/host/install/feature-mvpn.*.txt "$machineRoot"/host/install/machine-mvpn.*.txt | tr ' ' '\n' | sed 's/:.*$//'
	sed -n 's/^.*\[ -n "\${\(MVPN_[A-Z0-9_]*\):-}" \] || { echo "ERROR.*$/\1/p' "$featureRoot"/host/install/feature-mvpn.*.txt "$machineRoot"/host/install/machine-mvpn.*.txt
	sed -n 's/^case "\${\(MVPN_[A-Z0-9_]*\):-}" in$/\1/p' "$featureRoot"/host/install/feature-mvpn.*.txt "$machineRoot"/host/install/machine-mvpn.*.txt
} | tr '\n' ' ' )"
definedNames=" $( sed -n 's/^.*context-variable:\(MVPN_[A-Z0-9_]*\):define:.*$/\1/p' "$featureRoot/project.inf" "$machineRoot/project.inf" | tr '\n' ' ' )"
readNames="$( awk -f "$machineRoot/sh-test/MvpnMachineInputsNames.awk" "$machineRoot"/host/install/machine-mvpn.*.txt | sort -u )"

check "the fragments read some names, and some are guarded and some defined" '[ -n "$readNames" ] && [ "$guardedNames" != " " ] && [ "$definedNames" != " " ]'
for inputName in $readNames ; do
	check "$inputName is guarded, defined or may be empty" 'case "$guardedNames$definedNames $mayBeEmpty " in (*" $inputName "*) true ;; (*) false ;; esac'
done
for inputName in $( sed -n 's/^.*context-variable:\(MVPN_[A-Z0-9_]*\):define:.*$/\1/p' "$machineRoot/project.inf" ) ; do
	check "$inputName, which the machine gives a default, is read by a fragment of the machine" 'case " $( echo $readNames ) " in (*" $inputName "*) true ;; (*) false ;; esac'
done

echo "$failCount failed"
[ "$failCount" = 0 ]
