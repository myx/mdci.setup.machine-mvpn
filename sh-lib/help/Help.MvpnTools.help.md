📘 syntax: MvpnTools.fn.sh --activity-probe [--probe-time <secs>] [--monitor [--monitor-retention-days <N>]] --select-from-env
📘 syntax: MvpnTools.fn.sh --activity-probe [--probe-time <secs>] <ListDistroProjects-selector-flag>...
📘 syntax: MvpnTools.fn.sh --activity-probe-report [--probe-time <secs>] [--top <N>] [--format md|text] [--detail] [--skip-directions] [--skip-connections] [--skip-traffic] [--skip-protocol] [--monitor [--monitor-retention-days <N>]] --select-from-env
📘 syntax: MvpnTools.fn.sh --torrent-detect [--probe-time <secs>] [--monitor [--monitor-retention-days <N>]] --select-from-env
📘 syntax: MvpnTools.fn.sh --torrent-detect-report [--probe-time <secs>] [--top <N>] [--monitor [--monitor-retention-days <N>]] --select-from-env
📘 syntax: MvpnTools.fn.sh --runtime-status [--probe-time <secs>] --select-from-env
📘 syntax: MvpnTools.fn.sh --runtime-status-report [--probe-time <secs>] [--top <N>] [--format md|text] [--detail] [--skip-directions] [--skip-connections] [--skip-traffic] [--skip-protocol] --select-from-env
📘 syntax: MvpnTools.fn.sh [--help]

##  Summary:

		Probes every selected mvpn node over ssh, one connection a node, all
		nodes at once. It reads account activity from the tunnel daemons
		(WireGuard, AmneziaWG, IKEv2) and from packet headers, or looks for
		BitTorrent DHT messages. Logins are named by account, never by a tunnel
		address. Run it by its full path. Sourcing the file only defines the
		function.

##  Subcommands (exactly one):

		It may come first, or after the project selector flags.

		--activity-probe
			Reads the daemon state and captures packet headers on every node,
			and prints the ranked rows: `AGG_DIRECTIONS`, `AGG_CONNECTIONS`,
			`AGG_TRAFFIC`, `AGG_PROTOCOL`.

		--activity-probe-report
			The same probe, printed as a report: Most Hosts, Most Flows, Most
			Traffic, By Protocol (VPN), By Protocol (TCP/UDP), By Protocol
			(IP/IPv6).

		--runtime-status
			Reads the daemon state alone, with no capture window. It prints the
			same rows. Each active session counts as one host and one flow, and
			the traffic is the total since the tunnel started.

		--runtime-status-report
			The same read, printed as the report.

		--torrent-detect
			Captures UDP on the tunnel interfaces and prints one row a login:
			`login time hashes tunnel-ip node method`, tab-separated.

		--torrent-detect-report
			The same probe, printed as the "DHT Detections" markdown section.

##  Options:

		--probe-time <secs>
			Capture window on each node. Default: 45. `--runtime-status` has no
			window and ignores it. The ssh connect timeout is always 5 seconds.
			A connection is ended 60 seconds after the window, or after 20
			seconds for `--runtime-status`.

		--select-from-env
			Use the projects already selected in `$MDSC_SELECT_PROJECTS`.

		<ListDistroProjects-selector-flag>...
			Passed to `ListDistroProjects --select-execute-default`, which
			selects the projects and calls this command again. See
			`ListDistroProjects.fn.sh --help`.

		--top <N>
			Report variants only. It limits each of Most Hosts, Most Flows and
			Most Traffic (default 8), and a line `_..._` marks what was left
			out. By Protocol is never limited. In the DHT report it limits the
			logins shown (default: all), most hashes first. A monitor round
			still keeps every login.

		--detail
			Activity and status reports only. Adds under each login of Most Hosts
			its network prefixes, /16 for IPv4 and /56 for IPv6, at most 8.

		--format md|text
			Activity and status reports only. Default: md.

		--skip-directions
		--skip-connections
		--skip-traffic
		--skip-protocol
			Activity and status reports only. Leaves out Most Hosts, Most Flows,
			Most Traffic, or the three By Protocol sections.

		--monitor
			Activity probe and DHT probe only. Still one probe a call: call it
			again, from cron for one, to build history. State is under
			`$MMDAPP`:
			- `.local/temp/setup.machine-mvpn/torrent-monitor/` holds
			  `account-table.tsv`, `dht-report-count` and `round-<N>/`. The
			  report then shows the table of all rounds.
			- `.local/temp/setup.machine-mvpn/activity-monitor/` holds
			  `round-count` and `round-<N>/`. Rounds are not merged.

		--monitor-retention-days <N>
			Removes rounds older than N days. Default: 14.

		--help
			Prints this help.

##  Report notes:

		By Protocol (VPN) always shows WireGuard, AmneziaWG and IKEv2. The two
		other sections hide a line of zero. They measure the traffic on the
		node's `wan` interface. With no such packets they are derived from the
		tunnel type: WireGuard and AmneziaWG count as UDP, IKEv2 as IP/Other.

##  Notes:

		A selected project needs a `deploy-ssh-target:` Provides entry
		(host:port). One without it is left out.

		A node whose connection fails is named in a warning. The activity and
		status probes fail when no node returns activity. The DHT probe does
		not fail on an empty result: most probes see no BitTorrent traffic.

##  Examples:

		`/full/path/sh-scripts/MvpnTools.fn.sh --activity-probe-report --select-merged-keywords mvpn`

		`/full/path/sh-scripts/MvpnTools.fn.sh --select-merged-keywords mvpn --activity-probe-report --top 10 --format text --skip-directions --skip-connections`

		`/full/path/sh-scripts/MvpnTools.fn.sh --runtime-status-report --select-merged-keywords mvpn`

		`/full/path/sh-scripts/MvpnTools.fn.sh --torrent-detect-report --probe-time 60 --select-merged-keywords mvpn`

		`/full/path/sh-scripts/MvpnTools.fn.sh --torrent-detect --monitor --monitor-retention-days 7 --select-merged-keywords mvpn`

		# Inside a console where the projects are selected
		`MvpnTools --activity-probe-report --select-from-env`
