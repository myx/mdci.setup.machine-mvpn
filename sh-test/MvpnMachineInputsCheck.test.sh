#!/usr/bin/env bash
#
# No input of the machine fails silently. Every MVPN_ name a fragment of the
# machine reads is found by reading the fragments, and each must be one of
# three: named in a loud guard of a fragment of the machine or of the feature,
# which runs first, defined with a value in either project.inf, or listed here
# as one that may be empty, with the reason. A name between two @ is a
# placeholder of a template file and no input. A name the fragment writes as a
# setting is no input, so a read is a name the fragment expands with $ or
# loops over in a for list.
# A loud guard is a for list at the start of a line, a test of the form
# [ -n "${NAME:-}" ] || { echo "ERROR, or a case over "${NAME:-}".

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

# a machine with no entry nodes behind it has no transit pool, and a detector with no Slack token reports nowhere
mayBeEmpty="MVPN_AMNEZIAWG_TRANSIT_POOLS MVPN_DETECTOR_SLACK_TOKEN MVPN_DETECTOR_SLACK_CHANNEL"

guardedNames=" $( {
	sed -n 's/^for [A-Za-z]* in \(.*\) ; do$/\1/p' "$featureRoot"/host/install/feature-mvpn.*.txt "$machineRoot"/host/install/machine-mvpn.*.txt | tr ' ' '\n' | sed 's/:.*$//'
	sed -n 's/^.*\[ -n "\${\(MVPN_[A-Z0-9_]*\):-}" \] || { echo "ERROR.*$/\1/p' "$featureRoot"/host/install/feature-mvpn.*.txt "$machineRoot"/host/install/machine-mvpn.*.txt
	sed -n 's/^case "\${\(MVPN_[A-Z0-9_]*\):-}" in$/\1/p' "$featureRoot"/host/install/feature-mvpn.*.txt "$machineRoot"/host/install/machine-mvpn.*.txt
} | tr '\n' ' ' )"
definedNames=" $( sed -n 's/^.*context-variable:\(MVPN_[A-Z0-9_]*\):define:.*$/\1/p' "$featureRoot/project.inf" "$machineRoot/project.inf" | tr '\n' ' ' )"
readNames="$( LC_ALL=C awk -f "$machineRoot/sh-test/MvpnMachineInputsNames.awk" "$machineRoot"/host/install/machine-mvpn.*.txt | LC_ALL=C sort -u )"

check "the fragments read some names, and some are guarded and some defined" '[ -n "$readNames" ] && [ "$guardedNames" != " " ] && [ "$definedNames" != " " ]'
for inputName in $readNames ; do
	check "$inputName is guarded, defined or may be empty" 'case "$guardedNames$definedNames $mayBeEmpty " in (*" $inputName "*) true ;; (*) false ;; esac'
done
for inputName in $( sed -n 's/^.*context-variable:\(MVPN_[A-Z0-9_]*\):define:.*$/\1/p' "$machineRoot/project.inf" ) ; do
	check "$inputName, which the machine gives a default, is read by a fragment of the machine" 'case " $( echo $readNames ) " in (*" $inputName "*) true ;; (*) false ;; esac'
done

echo "$failCount failed"
[ "$failCount" = 0 ]
