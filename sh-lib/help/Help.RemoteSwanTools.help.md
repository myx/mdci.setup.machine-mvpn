📘 syntax: RemoteSwanTools.fn.sh --activity-probe [--probe-time <secs>] [--monitor [--monitor-retention-days <N>]] --select-from-env
📘 syntax: RemoteSwanTools.fn.sh --activity-probe [--probe-time <secs>] <ListDistroProjects-selector-flag>...
📘 syntax: RemoteSwanTools.fn.sh --activity-probe-report [--probe-time <secs>] [--top <N>] [--format md|text] [--detail] [--skip-directions] [--skip-connections] [--skip-traffic] [--skip-protocol] [--monitor [--monitor-retention-days <N>]] --select-from-env
📘 syntax: RemoteSwanTools.fn.sh --torrent-detect [--probe-time <secs>] [--monitor [--monitor-retention-days <N>]] --select-from-env
📘 syntax: RemoteSwanTools.fn.sh --torrent-detect-report [--probe-time <secs>] [--top <N>] [--monitor [--monitor-retention-days <N>]] --select-from-env
📘 syntax: RemoteSwanTools.fn.sh --runtime-status [--probe-time <secs>] --select-from-env
📘 syntax: RemoteSwanTools.fn.sh --runtime-status-report [--probe-time <secs>] [--top <N>] [--format md|text] [--detail] [--skip-directions] [--skip-connections] [--skip-traffic] [--skip-protocol] --select-from-env
📘 syntax: RemoteSwanTools.fn.sh [--help]

##  Summary:

		Unified swan-mesh diagnostic tool covering three independent data
		sources against every selected swan-node project, over ssh:
		general-purpose account-activity probing (WireGuard/AmneziaWG/
		IKEv2 daemon state via `SwanActivityCapture.sh`, plus a real
		timed packet-observation window via
		`SwanActivityTransportCapture.sh`), the same daemon-state-only
		read with no timed window at all (`--runtime-status[-report]`), and
		BitTorrent/DHT-detection probing (via `SwanTorrentDetectCapture.sh`).
		Renamed and consolidated from the earlier activity-only
		`RemoteSwanActivityReport.fn.sh`, which covered the first
		capability alone. Direct execution only -- run by full path, e.g.
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh <args>`. Sourcing this
		file only defines the function, matching the rest of the
		myx.distro-{source|deploy|system} `sh-scripts/*.fn.sh` family; it
		does not invoke a real probe.

		This is a one-shot, human-facing convenience tool -- a single probe
		per invocation, with no novelty tracking and no Slack posting. With
		`--monitor` (see Options below; `--runtime-status[-report]` does
		not support it), that one probe additionally reads, updates, and
		re-saves a small local state directory instead of being fully
		stateless -- still exactly one probe per invocation, never an
		internal loop; repeated invocation (an external cron/agent loop
		calling this tool again and again) is what accumulates history
		across rounds. Without `--monitor`, this remains fully stateless as
		before. It is unrelated to, and not invoked by,
		`keeper-ndm.swan-activity-watch.routine` or
		`keeper-ndm.swan-torrent-watch.routine`, which each run their own
		recurring, gated, multi-round procedure directly against the
		underlying `SwanActivityCapture.sh` / `SwanActivityTransportCapture.sh` / `SwanTorrentDetectCapture.sh` remote scripts, and the same
		`SwanActivityProbe.include`/`SwanTorrentDetect.include` local
		functions (`SwanActivityAggregate`/`SwanActivityReportFormat`/
		`SwanTorrentReportFormat`) this tool calls -- never through this
		driver.

		`--torrent-detect[-report]`'s output is keyed by resolved account
		id (never a bare tunnel IP -- a real bug this pass found and
		fixed live: `SwanTorrentDetectCapture.sh` now resolves every
		confirmed tunnel IP to its swan_id via WG/AWG public-key match or
		IKEv2 EAP identity, on the swan node itself, before ever emitting
		a row; an IP that doesn't resolve to a known account is dropped,
		never reported bare).

##  Arguments: none

		Project selection is always given as an option (see below), never
		a bare positional argument. The subcommand (below) is required,
		but does not have to be the first argument -- it may instead
		follow one or more project-selector flags (or `--select-from-env`),
		which is forwarded on to `ListDistroProjects` and re-invokes this
		command with the subcommand still in place once the selection is
		resolved. `--probe-time`/`--top`/`--format`/`--skip-*` are still
		only recognized once the subcommand itself has been seen.

##  Subcommands (exactly one required):

		--activity-probe
			Captures a general-purpose account-activity snapshot from
			every selected swan-node project -- both the instantaneous
			daemon-state read (`SwanActivityCapture.sh`) and a real,
			timed packet-observation window (`SwanActivityTransportCapture.sh`), run concurrently per node -- aggregates it
			locally (reconciling per-account host/flow counts against the
			real packet-observed data), and prints the raw aggregate rows
			(`AGG_DIRECTIONS`/`AGG_CONNECTIONS`/`AGG_TRAFFIC`/
			`AGG_PROTOCOL`) to stdout. No formatted report.

		--activity-probe-report
			Same probe and aggregation as `--activity-probe`, then prints
			the six-section markdown/text report (Most Hosts / Most Flows
			/ Most Traffic / By Protocol (VPN) / By Protocol (TCP/UDP) /
			By Protocol (IP/IPv6)) instead of the raw rows.

		--runtime-status
			Readily-available counters, NOT a timed probe: captures only
			the instantaneous daemon-state read (`SwanActivityCapture.sh`) from every selected swan-node project -- no
			`SwanActivityTransportCapture.sh` leg, no tcpdump window of
			any kind -- aggregates it locally, and prints the same raw
			aggregate rows `--activity-probe` does. A distinct, cheaper
			data source from `--activity-probe`, not a lighter mode of it:
			`AGG_DIRECTIONS`/`AGG_CONNECTIONS` here are always the
			daemon-state's own structural 1-host/1-flow-per-active-session
			figures, since there is no packet-observed data to reconcile
			against.

		--runtime-status-report
			Same probe and aggregation as `--runtime-status`, then prints
			the same four-section markdown/text report
			`--activity-probe-report` does, from daemon-state-only data.

		--torrent-detect
			Captures a DHT-detection snapshot from every selected
			swan-node project, groups it locally by resolved account id,
			and prints the raw `<account_id>\t<probe-timestamp-utc>\t
			<hashes_csv>\t<tunnel_ip>\t<node>\t<method>` rows to stdout
			(`<method>` is "WG key match", "AWG key match", or "IKEv2 EAP
			identity"). No formatted report.

		--torrent-detect-report
			Same probe and grouping as `--torrent-detect`, then prints the
			"# DHT Detections" markdown report instead of the raw rows.

##  Options:

		--probe-time <secs>
			Default: 45. For `--torrent-detect[-report]`: the per-node
			tcpdump capture-duration window (was hardcoded 50s before this
			reformat; `keeper-ndm.swan-torrent-watch.routine`'s own bare
			invocation of `SwanTorrentDetectCapture.sh`, with no argument,
			still defaults to 50s, unaffected by this driver's own
			default). For `--activity-probe[-report]`: the per-node
			tcpdump capture-duration window for its real
			packet-observation leg (`SwanActivityTransportCapture.sh`)
			only -- NOT an ssh ConnectTimeout (each node's own single ssh
			connection has a short fixed 5s ConnectTimeout instead,
			decoupled from `--probe-time`; tying it to probe-time made an
			unreachable node hang for the full probe window just to fail
			the ssh handshake, a real bug fixed in an earlier pass). Both
			its daemon-state leg (`SwanActivityCapture.sh`) and its
			transport-capture leg (`SwanActivityTransportCapture.sh`) run
			within that one connection (`SwanActivityCombinedCapture.sh`
			backgrounds both on the remote node itself) -- the
			daemon-state leg has no duration of its own to parameterize
			at all. For `--runtime-status[-report]`: NOT a capture
			window, and NOT a ConnectTimeout override either -- this
			subcommand has no packet-observation leg and, like every
			other connection in this tool, a fixed 5s ConnectTimeout --
			this flag has no effect on it.

		--select-from-env
			Uses the project set already selected in `$MDSC_SELECT_PROJECTS`
			(set by a caller such as `ListDistroProjects`). Errors if empty.

		<ListDistroProjects-selector-flag>...
			Any option not recognized below (e.g. `--select-merged-keywords
			<kw>`) is passed straight through to
			`ListDistroProjects --select-execute-default RemoteSwanTools
			<subcommand> --probe-time <secs> [report-flags...] <args>`,
			which resolves the project selection and re-invokes this
			command with `--select-from-env`. See `ListDistroProjects.fn.sh
			--help` for the full selector vocabulary. This also works with
			a selector flag arriving *before* the subcommand (e.g.
			`--select-merged-keywords swan --activity-probe`) -- the
			selector flag is recognized first, round-trips through
			`ListDistroProjects` the same way, and the subcommand is picked
			up once the selection comes back via `--select-from-env`.

		--top <N>
			`-report` variants only -- errors otherwise. Caps the report's
			list length: each of "Most Hosts"/"Most Flows"/"Most Traffic"
			for `--activity-probe-report`/`--runtime-status-report`
			(default 8, set by `SwanActivityReportFormat`, per the
			human-owner's own settled 8-item-cap default) -- whenever more
			entries exist beyond the effective cap, a trailing line
			reading exactly `_..._` is appended (same convention applies
			to "Most Hosts"'s own nested per-network-prefix breakdown,
			separately capped at 8 with its own `_..._` marker). Does NOT
			apply to that same report's "# By Protocol" section, which is
			always exactly 8 fixed lines, not a ranked/truncatable list;
			the number of tunnel-IP rows for `--torrent-detect-report`
			(default: no cap -- applied by this tool itself, since
			`SwanTorrentReportFormat` has no length-cap concept of
			its own; no `_..._` marker for that subcommand).

		--detail
			`--activity-probe-report`/`--runtime-status-report` only --
			errors on `--torrent-detect-report`. "# Most Hosts" always
			shows each account's own true distinct-host count and
			distinct-network-prefix ("nets") count on one line
			(`` `<id>`: **<M>** nets, **<N>** hosts ``, ranked by nets
				first, hosts second); `--detail` adds,
			per account, a nested "  - <prefix>" sub-list underneath (IPv4
			reduced to its /16, IPv6 to its /56 -- never a raw per-IP
			listing), ranked by how many observed hosts fall under each
			prefix, capped at 8 with its own `_..._` overflow line. Without
			`--detail`, only the one summary line per account is shown.

		--format md|text
			`--activity-probe-report`/`--runtime-status-report` only --
			errors on `--torrent-detect-report`, which has no text-mode
			formatter (`SwanTorrentReportFormat` only ever emits markdown).
			Selects markdown (default) or plain-text report output.

		--skip-directions
		--skip-connections
		--skip-traffic
		--skip-protocol
			`--activity-probe-report`/`--runtime-status-report` only --
			errors on `--torrent-detect-report`, whose report has a single,
			always-shown "# DHT Detections" section with no skip-flag
			support. Omits the named report section entirely. May be
			combined; skipping all four produces an empty report body,
			not an error.

			`--skip-protocol` omits "# By Protocol": two groups, always all
			8 lines total, neither group labeled on the rendered line
			itself (group membership alone conveys CLIENT-ENTRANCE vs.
			WAN-EXIT) -- WireGuard, AmneziaWG, IKEv2, each with its own
			category name bolded, showing only the combined rx+tx figure,
			always shown even at zero, sorted descending by rx+tx; then
			TCP, UDP, IPv4, IPv6, "IP (Other, non-TCP, non-UDP)", each with
			its own category name bolded and showing the combined figure
			plus a "(rx X, tx Y)" breakdown, also sorted descending by
			rx+tx but with any exactly-zero line hidden. WireGuard/
			AmneziaWG/IKEv2 measure real, directly observed CLIENT-
			ENTRANCE traffic (this account's own tunnel address talking
			through wg0/awg0/the IKEv2 interface) read directly off each
			daemon-state row's own protocol tag. TCP/UDP/IPv4/IPv6/
			IP(Other) measure real WAN-EXIT traffic, observed on the
			node's own `wan` interface (post-NAT, de-tunneled) whenever
			this probe's packet-observation leg
			(`SwanActivityTransportCapture.sh`) produced any such rows
			at all this window; only when it produced none (no `wan`
			interface present, or a genuinely empty capture window) does
			this fall back to an honest approximation derived from each
			tunnel type's own fixed transport instead: TCP is then a
			certain 0 (no captured tunnel type ever carries data over
			TCP, so this fallback line is always hidden); UDP is WireGuard
			+ AmneziaWG combined (both are UDP-encapsulated by protocol
			definition); IP(Other, non-TCP, non-UDP) is IKEv2 (its data
			plane is ESP, IP protocol 50 -- a NAT-traversed IKEv2 session
			can legitimately run ESP-in-UDP instead, but this fallback
			can't tell the two cases apart, so that ambiguity lands here
			rather than being silently guessed into UDP). Full
			real-vs-derived rule and derivation detail in
			`SwanActivityProbe.include`'s own `SwanActivityAggregate`
			header.

		--monitor
			Any subcommand except `--runtime-status[-report]` (errors --
			this subcommand aggregates readily-available counters only,
			with no persisted round state of its own). Still exactly one
			probe -- no internal loop, no sleep, no signal handling. Before
			this round's own output is produced, merges/persists it into a
			small local state directory and prunes old rounds by date; see
			`--monitor-retention-days` below and each capability's own
			state shape. Own, isolated state directory per capability --
			never shared with the other capability, and never the same
			files `keeper-ndm.swan-torrent-watch.routine`'s/`keeper-ndm.swan-
			activity-watch.routine`'s own live agent-driven sweeps use
			(same parent directory, own subdirectory: `script-monitor/`).

			`--torrent-detect[-report] --monitor`: merges this round's
			tunnel-IP rows into `.../keeper-ndm.swan-torrent-watch/
			script-monitor/account-table.tsv` (union of hashes per IP,
			last-seen timestamp updated only for IPs confirmed this
			round), advances `dht-report-count`, and saves this round's
			own raw output under `round-<N>/` with a `DONE` marker.
			Deliberately keyed by tunnel IP, NOT a resolved account id --
			same identity-resolution limitation as the base capability
			(see above); never conflated with the routine's own
			account-id-keyed `account-table.tsv`.

			`--activity-probe[-report] --monitor`: saves this round's own
			aggregate output under `.../keeper-ndm.swan-activity-watch/
			script-monitor/round-<N>/` with a `DONE` marker, and advances
			`round-count`. No cross-round merge -- this capability's own
			routine deliberately scores every ranking from one probe's
			own snapshot alone, with no cross-round accumulation of any
			kind; `--monitor` here only adds persisted history + pruning,
			never a running account/session table.

		--monitor-retention-days <N>
			`--monitor` only. Deletes any `round-<N>/` directory older
			than <N> days, every `--monitor` invocation -- date-based
			retention, not a round-count cap. Default: 14.

		--help
			Prints command help and exits.

##  Notes:

		Every swan-node project selected must carry a `deploy-ssh-target:`
		Provides entry (host:port) -- projects without one are silently
		excluded from the task list, not reported as an error.

		`--activity-probe[-report]`/`--runtime-status[-report]`: if every
		selected node's daemon-state capture fails or returns no rows, the
		command fails loudly (non-zero exit, per-node `.activity.err`
		excerpts printed) rather than emitting an empty report -- an
		account-activity daemon-state read returning truly nothing from
		every node is not a normal outcome. For `--activity-probe[-report]`
		specifically, an all-empty result from its own packet-observation
		leg is NOT a hard error the same way -- a probe window with
		genuinely zero packets crossing an otherwise-idle account is
		normal, and `SwanActivityAggregate` simply falls back to
		daemon-derived per-account entries in that case.

		`--torrent-detect[-report]`: zero DHT rows from every node is a
		NORMAL, non-error outcome (most probes see no BitTorrent traffic)
		-- per-node `.torrent.err` excerpts are still printed for
		diagnosis, but the command does not fail on an all-empty result by
		itself.

##  Examples:

		# Activity report on every swan node reachable from the merged "swan" keyword
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --activity-probe-report --select-merged-keywords swan`

		# Same, selector flag typed first -- subcommand ordering is flexible
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --select-merged-keywords swan --activity-probe-report`

		# Same, top 10 per section, plain text, traffic section only
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --select-merged-keywords swan --activity-probe-report --top 10 --format text --skip-directions --skip-connections`

		# Same, with Most Hosts's own nested per-network-prefix breakdown
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --select-merged-keywords swan --activity-probe-report --detail`

		# Fast daemon-state-only status report, no timed capture window
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --runtime-status-report --select-merged-keywords swan`

		# Raw activity aggregate rows, 20s ssh ConnectTimeout
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --activity-probe --probe-time 20 --select-merged-keywords swan`

		# DHT-detection report, 60s capture window per node
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --torrent-detect-report --probe-time 60 --select-merged-keywords swan`

		# Raw DHT-detection rows (resolved account ids, plus tunnel_ip/node/method)
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --torrent-detect --select-merged-keywords swan`

		# One probe, persisted/resumed against local state, 7-day round retention
		# (repeat this same call on a cron/agent loop to accumulate history)
		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --torrent-detect --monitor --monitor-retention-days 7 --select-merged-keywords swan`

		# Inside a console where MDSC_SELECT_PROJECTS is already set
		`RemoteSwanTools --activity-probe-report --select-from-env`

		`/full/path/sh-scripts/RemoteSwanTools.fn.sh --help`
