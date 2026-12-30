#!/usr/bin/env bash
# Probes of the selected mvpn nodes over ssh: account activity, runtime status, DHT detection.

[ -z "${LC_ALL:-}" ] || { LANG="$LC_ALL" ; export LANG ; unset LC_ALL ; } ; LC_COLLATE=C ; export LC_COLLATE
set -e
[ -d "$MMDAPP" ] || { echo 'ERROR: $MMDAPP is not set or not a directory!' >&2 ; exit 1 ; }

echo "MvpnTools: Working at: $MMDAPP, Filter: $*" >&2

MvpnTools(){

	local MDSC_CMD="MvpnTools"
	[ -z "$MDSC_DETAIL" ] || echo "> $MDSC_CMD $*" >&2

	set -e

	if [ -z "$MDLT_ORIGIN" ] || ! type DistroSystemContext >/dev/null 2>&1 ; then
		. "${MDLT_ORIGIN:=$MMDAPP/.local}/myx/myx.distro-system/sh-lib/SystemContext.include"
		DistroSystemContext --distro-path-auto
	fi

	local MVPN_LIB_DIR="$MMDAPP/source/myx/mdci-packages-myx/setup.machine-mvpn/sh-lib"
	local subList="--activity-probe, --activity-probe-report, --torrent-detect, --torrent-detect-report, --runtime-status, or --runtime-status-report"

	# the subcommand may follow the selector: ListDistroProjects takes the selector and calls again with --select-from-env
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
					echo "$MDSC_CMD: ERROR: missing/unknown subcommand -- expected $subList after --select-from-env (see --help)" >&2
					return 1
				;;
			esac
		;;
		--*)
			Require ListDistroProjects
			ListDistroProjects --select-execute-default MvpnTools "$@"
			return
		;;
		*)
			echo "$MDSC_CMD: ERROR: missing/unknown subcommand -- expected $subList as the first argument (see --help)" >&2
			return 1
		;;
	esac

	local isReportMode=false isActivity=true isRuntimeStatus=false
	case "$subCommand" in
		*-report) isReportMode=true ;;
	esac
	case "$subCommand" in
		--torrent-detect*) isActivity=false ;;
		--runtime-status*) isRuntimeStatus=true ;;
	esac

	local probeTime=45 reportArgs="" monitorMode=false monitorRetentionDays=14 selectorArgs
	selectorArgs=()

	while [ "$#" -gt 0 ] ; do
		case "$1" in
			--probe-time)
				probeTime="$2"
				shift 2
			;;
			--monitor)
				if [ "$isRuntimeStatus" = true ] ; then
					echo "$MDSC_CMD: ERROR: --monitor does not apply to $subCommand: it keeps no rounds (see --help)" >&2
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
					echo "$MDSC_CMD: ERROR: --top only applies to a -report variant" >&2
					return 1
				fi
				reportArgs="$reportArgs --top $2"
				shift 2
			;;
			--format|--skip-directions|--skip-connections|--skip-traffic|--skip-protocol|--detail)
				if [ "$isReportMode" != true ] ; then
					echo "$MDSC_CMD: ERROR: $1 only applies to a -report variant" >&2
					return 1
				fi
				if [ "$isActivity" != true ] ; then
					echo "$MDSC_CMD: ERROR: $1 does not apply to --torrent-detect-report: it prints one markdown section" >&2
					return 1
				fi
				if [ "$1" = --format ] ; then
					reportArgs="$reportArgs --format $2"
					shift 2
				else
					reportArgs="$reportArgs $1"
					shift
				fi
			;;
			--select-from-env)
				shift
				if [ -z "${MDSC_SELECT_PROJECTS:0:1}" ] ; then
					echo "ERROR: $MDSC_CMD: --select-from-env no projects selected!" >&2
					return 1
				fi
			;;
			--*)
				selectorArgs+=( "$1" )
				shift
			;;
			*)
				if [ "${#selectorArgs[@]}" = 0 ] ; then
					echo "$MDSC_CMD: ERROR: unknown argument: $1 (see --help)" >&2
					return 1
				fi
				selectorArgs+=( "$1" )
				shift
			;;
		esac
	done

	# ListDistroProjects stops at the first word it does not own: the selector goes first, then the subcommand and its options
	if [ "${#selectorArgs[@]}" != 0 ] ; then
		Require ListDistroProjects
		local monitorForward=""
		[ "$monitorMode" != true ] || monitorForward="--monitor --monitor-retention-days $monitorRetentionDays"
		ListDistroProjects --select-execute-default MvpnTools "${selectorArgs[@]}" "$subCommand" --probe-time "$probeTime" $reportArgs $monitorForward
		return
	fi

	local taskList
	taskList="$( Distro ListDistroProvides --select-from-env --filter-own-provides-column "deploy-ssh-target:" )"

	case "$subCommand" in
		--activity-probe*|--runtime-status*)
			type MvpnActivityProbe >/dev/null 2>&1 || . "$MVPN_LIB_DIR/MvpnActivityProbe.include"
		;;
		--torrent-detect*)
			type MvpnTorrentDetect >/dev/null 2>&1 || . "$MVPN_LIB_DIR/MvpnTorrentDetect.include"
		;;
	esac

	local activityMonitorDays="" torrentMonitorArgs=""
	if [ "$monitorMode" = true ] ; then
		activityMonitorDays="$monitorRetentionDays"
		torrentMonitorArgs="--monitor $monitorRetentionDays"
	fi

	case "$subCommand" in
		--activity-probe|--activity-probe-report)
			MvpnActivityProbe "$MVPN_LIB_DIR" "$probeTime" "$isReportMode" "$taskList" "$activityMonitorDays" $reportArgs
		;;
		--torrent-detect|--torrent-detect-report)
			MvpnTorrentDetect "$MVPN_LIB_DIR" "$probeTime" "$isReportMode" "$taskList" $reportArgs $torrentMonitorArgs
		;;
		--runtime-status|--runtime-status-report)
			MvpnRuntimeStatus "$MVPN_LIB_DIR" "$probeTime" "$isReportMode" "$taskList" $reportArgs
		;;
	esac
}

case "$0" in
	*/sh-scripts/MvpnTools.fn.sh)
		if [ -z "$1" ] || [ "$1" = "--help" ] ; then
			. "$MMDAPP/source/myx/mdci-packages-myx/setup.machine-mvpn/sh-lib/help/Help.MvpnTools.include"
			exit 1
		fi

		MvpnTools "$@"
	;;
esac
