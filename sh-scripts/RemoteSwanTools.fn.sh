#!/usr/bin/env bash

set -e
[ -d "$MMDAPP" ] || (echo 'ERROR: $MMDAPP is not set or not a directory!' >&2 && exit 1)

echo "RemoteSwanTools: Working at: $MMDAPP, Filter: $@" >&2

RemoteSwanTools(){

	local MDSC_CMD="RemoteSwanTools"
	[ -z "$MDSC_DETAIL" ] || echo "> $MDSC_CMD $@" >&2

	set -e

	if [ -z "$MDLT_ORIGIN" ] || ! type DistroSystemContext >/dev/null 2>&1 ; then
		. "${MDLT_ORIGIN:=$MMDAPP/.local}/myx/myx.distro-system/sh-lib/SystemContext.include"
		DistroSystemContext --distro-path-auto
	fi

	type Parallel >/dev/null 2>&1 || \
		. "$( myx.common which lib/parallel )"

	local SWAN_LIB_DIR="$MMDAPP/source/myx/mdci-packages-myx/setup.machine-mvpn/sh-lib"

	type SwanActivityProbe >/dev/null 2>&1 || . "$SWAN_LIB_DIR/SwanActivityProbe.include"
	type SwanTorrentDetect >/dev/null 2>&1 || . "$SWAN_LIB_DIR/SwanTorrentDetect.include"
	# Sourced here, unconditionally alongside the two above, rather than
	# lazily inside SwanTorrentDetect/SwanActivityProbe's own --monitor
	# branch: both of those functions set their own `trap ... RETURN`
	# early (to clean up $workDir) before ever reaching that branch, and
	# bash fires a RETURN trap on ANY sourced-script completion, not only
	# the enclosing function's own return -- sourcing a file from inside
	# an already-trapped function deletes $workDir mid-run. Sourcing here
	# instead, before either function's own trap exists, avoids that
	# entirely.
	type SwanMonitorNextRound >/dev/null 2>&1 || . "$SWAN_LIB_DIR/SwanMonitorState.include"

	# The subcommand no longer has to be the literal first argument: a
	# selector flag (or --select-from-env) is allowed to come first too,
	# matching the sibling convention used across
	# myx.distro-source/deploy/system's own Execute*/Deploy*/List*Targets
	# .fn.sh scripts -- an unrecognized leading "--*" flag round-trips
	# through ListDistroProjects, which consumes the selector
	# expression(s) and re-invokes this command with "--select-from-env"
	# plus whatever tail remains, so the subcommand is picked up on that
	# second entry instead. Unlike the old single-purpose
	# RemoteSwanActivityReport.fn.sh (which had no subcommand of its own
	# and so could treat a bare selector flag or --select-from-env as
	# $1), a selector flag or --select-from-env arriving here still
	# requires a subcommand to follow (either immediately, or after the
	# round trip) -- forwarding it on its own would silently lose which
	# capability was being asked for.
	local subCommand
	case "$1" in
		--activity-probe|--activity-probe-report|--torrent-detect|--torrent-detect-report|--runtime-status|--runtime-status-report)
			subCommand="$1"
			shift
		;;
		--select-from-env)
			shift
			if [ -z "${MDSC_SELECT_PROJECTS:0:1}" ] ; then
				echo "ERROR: $MDSC_CMD: --select-from-env no projects selected!" >&2
				return 1
			fi
			case "$1" in
				--activity-probe|--activity-probe-report|--torrent-detect|--torrent-detect-report|--runtime-status|--runtime-status-report)
					subCommand="$1"
					shift
				;;
				*)
					echo "$MDSC_CMD: ERROR: missing/unknown subcommand -- expected --activity-probe, --activity-probe-report, --torrent-detect, --torrent-detect-report, --runtime-status, or --runtime-status-report after --select-from-env (see --help)" >&2
					return 1
				;;
			esac
		;;
		--*)
			Require ListDistroProjects
			ListDistroProjects --select-execute-default RemoteSwanTools "$@"
			return 0
		;;
		*)
			echo "$MDSC_CMD: ERROR: missing/unknown subcommand -- expected --activity-probe, --activity-probe-report, --torrent-detect, --torrent-detect-report, --runtime-status, or --runtime-status-report as the first argument (see --help)" >&2
			return 1
		;;
	esac

	local isReportMode=false
	case "$subCommand" in
		*-report) isReportMode=true ;;
	esac
	local isActivity=false
	case "$subCommand" in
		--activity-probe|--activity-probe-report|--runtime-status|--runtime-status-report) isActivity=true ;;
	esac
	local isRuntimeStatus=false
	case "$subCommand" in
		--runtime-status|--runtime-status-report) isRuntimeStatus=true ;;
	esac

	local probeTime=45
	local reportArgs=""
	# --monitor: still exactly one probe per invocation (see
	# SwanTorrentDetect.include's/SwanActivityProbe.include's own header
	# comments for the full read-merge-write/prune behavior this adds --
	# no internal loop, no sleep, no signal handling lives here). Default
	# retention matches the human-owner's own "eventually prune by date"
	# framing with a plain, generous floor -- 14 days of round-N history
	# is enough to look back over a couple of weeks of monitoring without
	# growing unbounded; not independently confirmed against a specific
	# disk-budget number.
	local monitorMode=false
	local monitorRetentionDays=14

	while true ; do
		case "$1" in
			--probe-time)
				probeTime="$2"
				shift 2
			;;
			--monitor)
				if [ "$isRuntimeStatus" = true ] ; then
					echo "$MDSC_CMD: ERROR: --monitor does not apply to $subCommand -- it aggregates readily-available counters only, with no persisted round state of its own (see --help)" >&2
					return 1
				fi
				monitorMode=true
				shift
			;;
			--monitor-retention-days)
				if [ "$isRuntimeStatus" = true ] ; then
					echo "$MDSC_CMD: ERROR: --monitor-retention-days does not apply to $subCommand (see --help)" >&2
					return 1
				fi
				monitorRetentionDays="$2"
				shift 2
			;;
			--top)
				if [ "$isReportMode" != true ] ; then
					echo "$MDSC_CMD: ERROR: --top only applies to $subCommand's -report variant" >&2
					return 1
				fi
				# Understood by both SwanActivityReportFormat
				# (--activity-probe-report) and SwanTorrentDetect's own
				# arg loop (--torrent-detect-report) -- safe to carry in
				# the one shared $reportArgs either way.
				reportArgs="$reportArgs --top $2"
				shift 2
			;;
			--format)
				if [ "$isReportMode" != true ] ; then
					echo "$MDSC_CMD: ERROR: --format only applies to a -report variant" >&2
					return 1
				fi
				if [ "$isActivity" != true ] ; then
					echo "$MDSC_CMD: ERROR: --torrent-detect-report has no --format support -- SwanTorrentReportFormat only ever emits markdown (see SwanTorrentDetect.include's own header)" >&2
					return 1
				fi
				reportArgs="$reportArgs --format $2"
				shift 2
			;;
			--skip-directions|--skip-connections|--skip-traffic|--skip-protocol)
				if [ "$isReportMode" != true ] ; then
					echo "$MDSC_CMD: ERROR: $1 only applies to a -report variant" >&2
					return 1
				fi
				if [ "$isActivity" != true ] ; then
					echo "$MDSC_CMD: ERROR: $1 does not apply to --torrent-detect-report -- its report has a single, always-shown \"# DHT Detections\" section with no skip-flag support" >&2
					return 1
				fi
				reportArgs="$reportArgs $1"
				shift
			;;
			--detail)
				if [ "$isReportMode" != true ] ; then
					echo "$MDSC_CMD: ERROR: --detail only applies to a -report variant" >&2
					return 1
				fi
				if [ "$isActivity" != true ] ; then
					echo "$MDSC_CMD: ERROR: --detail does not apply to --torrent-detect-report -- its report has a single, always-shown \"# DHT Detections\" section with no --detail support" >&2
					return 1
				fi
				# Understood by SwanActivityReportFormat (--activity-probe-report
				# and --runtime-status-report alike) -- gates "# Most Hosts"'s
				# own nested per-network-prefix breakdown; the top-line
				# hosts/nets counts always show regardless.
				reportArgs="$reportArgs --detail"
				shift
			;;
			--select-from-env)
				shift
				if [ -z "${MDSC_SELECT_PROJECTS:0:1}" ] ; then
					echo "ERROR: $MDSC_CMD: --select-from-env no projects selected!" >&2
					return 1
				fi
				break
			;;
			--*)
				# The real ListDistroProjects-selector flag(s) still in
				# "$@" must come first here -- ListDistroProjects only
				# recognizes its own selector syntax at the front of what
				# it's given, and stops (breaking its own parse loop) at
				# the first flag it doesn't own. $subCommand/--probe-time/
				# $reportArgs are not ListDistroProjects syntax, so they
				# go last, to be handed back untouched as the tail after
				# "--select-from-env" on the round-trip re-invocation
				# (picked up by this function's own top-of-function gate).
				Require ListDistroProjects
				local monitorForward=""
				[ "$monitorMode" = true ] && monitorForward="--monitor --monitor-retention-days $monitorRetentionDays"
				ListDistroProjects --select-execute-default RemoteSwanTools "$@" "$subCommand" --probe-time "$probeTime" $reportArgs $monitorForward
				return 0
			;;
			*)
				break
			;;
		esac
	done

	local taskList="$(
		Distro ListDistroProvides --select-from-env \
			--filter-own-provides-column "deploy-ssh-target:" \
	)"

	# SwanActivityProbe takes monitorRetentionDays as its own 5th
	# positional argument (empty string: not monitoring); SwanTorrentDetect
	# takes it as a "--monitor <N>" named flag alongside its own "--top"
	# -- each include's own calling convention, kept as-is rather than
	# unified into one shared shape.
	local activityMonitorArg="" torrentMonitorArgs=""
	if [ "$monitorMode" = true ] ; then
		activityMonitorArg="$monitorRetentionDays"
		torrentMonitorArgs="--monitor $monitorRetentionDays"
	fi

	case "$subCommand" in
		--activity-probe)
			SwanActivityProbe "$SWAN_LIB_DIR" "$probeTime" false "$taskList" "$activityMonitorArg"
		;;
		--activity-probe-report)
			SwanActivityProbe "$SWAN_LIB_DIR" "$probeTime" true "$taskList" "$activityMonitorArg" $reportArgs
		;;
		--torrent-detect)
			# $reportArgs is always empty here -- --top is rejected above
			# for any non-"-report" subcommand, so this branch never needs
			# it.
			SwanTorrentDetect "$SWAN_LIB_DIR" "$probeTime" false "$taskList" $torrentMonitorArgs
		;;
		--torrent-detect-report)
			SwanTorrentDetect "$SWAN_LIB_DIR" "$probeTime" true "$taskList" $reportArgs $torrentMonitorArgs
		;;
		--runtime-status)
			SwanRuntimeStatus "$SWAN_LIB_DIR" "$probeTime" false "$taskList"
		;;
		--runtime-status-report)
			SwanRuntimeStatus "$SWAN_LIB_DIR" "$probeTime" true "$taskList" $reportArgs
		;;
	esac
}

case "$0" in
	*/sh-scripts/RemoteSwanTools.fn.sh)
		if [ -z "$1" ] || [ "$1" = "--help" ] ; then
			. "$MMDAPP/source/myx/mdci-packages-myx/setup.machine-mvpn/sh-lib/help/Help.RemoteSwanTools.include"
			exit 1
		fi

		RemoteSwanTools "$@"
	;;
esac
