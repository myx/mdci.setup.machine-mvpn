# Extracted from SwanActivityProbe.include's own SwanActivityAggregate()
# shell function -- see that function's own header comment (in
# SwanActivityProbe.include) for the full account-ranking spec this
# implements. Invoked as:
#   awk -F'\t' -v OFS='\t' -f "$MVPN_LIB_DIR/SwanActivityAggregate.awk" \
#     <daemon-merged.tsv> [transport-merged.tsv]
#
# First file (required), 8 columns: entry_node login_id protocol family
# exit_node remote_host rx tx -- SwanActivityCapture.sh's own
# daemon-state snapshot.
# Second file (optional), three row shapes, all 5 tab-separated fields,
# told apart by literal column 1 rather than column count (all three
# happen to be 5 columns):
#   login_id transport remote_host remote_port bytes -- per-account
#     packet-observed tuples (real, but never a valid login_id is
#     literally "WAN_EXIT" or "CLIENT_TRAFFIC" -- account ids come from
#     /usr/local/etc/vpnmanager/accounts/*.account.json, never either
#     literal string).
#   CLIENT_TRAFFIC login_id protocol rx|tx bytes -- real, per-window,
#     direction-split per-account bytes tagged by which tunnel
#     interface actually carried them (WireGuard/AmneziaWG/IKEv2), from
#     SwanActivityTransportCapture.sh's own tunnel-side capture (see
#     that script's own header).
#   WAN_EXIT <TRANSPORT|FAMILY> <category> <rx|tx> <bytes> -- the
#     fleet-node-scoped, non-per-account rows
#     SwanActivityTransportCapture.sh's own separate `wan`-interface leg
#     emits (see that script's own header) -- real, directly observed
#     TCP/UDP/IPv4/IPv6
#     WAN-exit traffic, post-NAT/post-detunnel.
#
# Emits the three account rankings (AGG_DIRECTIONS/AGG_CONNECTIONS/
# AGG_TRAFFIC) plus the fixed 8-line, 2-group AGG_PROTOCOL breakdown --
# all unsorted here (AGG_PROTOCOL's own two groups included);
# SwanActivityAggregate's own shell body pipes this output through
# `sort`/`cut` afterwards to produce the final ranked sections.
#
# AGG_TRAFFIC: real, per-account per-window CLIENT_TRAFFIC bytes
# (honestly 0 for an account that moved nothing this window) whenever
# the transport file contributed at least one CLIENT_TRAFFIC row this
# probe (sawClientTraffic) -- gated the same whole-probe way as the
# CLIENT_IN group below, never per-account: an idle account's own
# cumulative-since-tunnel-start fallback runs many orders of magnitude
# larger than any real per-window figure, so a per-account gate would
# let a handful of quiet-this-round-but-historically-heavy accounts
# drown out every real observation in the "Most Traffic" ranking.
#
# AGG_PROTOCOL's own CLIENT_IN group (WireGuard/AmneziaWG/IKEv2): real,
# directly observed figures whenever the transport file contributed at
# least one CLIENT_TRAFFIC row this probe (sawClientTraffic) -- summed
# straight off those rows, never derived. Only when the transport file
# produced no CLIENT_TRAFFIC rows at all this probe (no transport file,
# or a genuinely empty capture window) does this fall back to the
# daemon-state file's own per-protocol cumulative rx/tx -- same
# fallback shape the WAN_EXIT group below already uses.
#
# AGG_PROTOCOL's own WAN_EXIT group (TCP/UDP/IPv4/IPv6/IP(Other)): real,
# directly observed WAN-exit figures whenever the transport file
# contributed at least one "WAN_EXIT ..." row this probe (sawWanExit) --
# summed straight off those rows, never derived. Only when the
# transport file produced no WAN_EXIT rows at all this probe (e.g. no
# `wan` interface present on any node, or a genuinely empty capture
# window) does this fall back to the old honest-approximation-from-
# tunnel-type derivation (TCP certain 0/0; UDP = WireGuard+AmneziaWG;
# IP(Other) = IKEv2 ESP) computed from the first (daemon-state) file's
# own protocol tags.
FNR==NR {
	if (NF < 8) next
	id = $2; proto = $3; fam = $4; host = $6; rx = $7+0; tx = $8+0
	hostkey = id SUBSEP host
	if (!(hostkey in seen_host)) {
		seen_host[hostkey] = 1
		daemon_dircount[id]++
		daemon_hostlist[id] = (daemon_dircount[id] == 1) ? host : daemon_hostlist[id] " " host
	}
	daemon_conncount[id]++
	rxsum[id] += rx
	txsum[id] += tx
	ids[id] = 1
	protorx[proto] += rx; prototx[proto] += tx
	famrx[fam]      += rx; famtx[fam]      += tx
	next
}
$1 == "CLIENT_TRAFFIC" {
	# Real per-account, per-window bytes captured on the tunnel-side
	# interfaces (WireGuard/AmneziaWG/IKEv2) and tagged by protocol
	# before SwanActivityTransportCapture.sh ever merges them -- see
	# that script's own header for the CLIENT_TRAFFIC row shape.
	if (NF < 5) next
	sawClientTraffic = 1
	id = $2; proto = $3; dir = $4; b = $5+0
	if (dir == "rx") { pktProtoRx[proto] += b; pktIdRx[id] += b; } else { pktProtoTx[proto] += b; pktIdTx[id] += b; }
	ids[id] = 1
	next
}
$1 == "WAN_EXIT" {
	# Real WAN-exit leg row: WAN_EXIT <TRANSPORT|FAMILY> <category> <rx|tx> <bytes>
	# -- fleet-node-scoped, never per-account (see this file's own header
	# and SwanActivityTransportCapture.sh's own header for why).
	if (NF < 5) next
	sawWanExit = 1
	dim = $2; cat = $3; dir = $4; b = $5+0
	if (dim == "TRANSPORT") {
		if (dir == "rx") wanTransRx[cat] += b; else wanTransTx[cat] += b
	} else if (dim == "FAMILY") {
		if (dir == "rx") wanFamRx[cat] += b; else wanFamTx[cat] += b
	}
	next
}
{
	if (NF < 5) next
	# Real packet-observed row: login_id transport remote_host
	# remote_port bytes -- "bytes" itself is never used here (it
	# collapses both directions onto one tuple, see that script's own
	# header), only presence/distinctness feeds AGG_DIRECTIONS/
	# AGG_CONNECTIONS's own reconciliation.
	id = $1; transport = $2; host = $3; port = $4
	pktkey = id SUBSEP host
	if (!(pktkey in pkt_seen_host)) {
		pkt_seen_host[pktkey] = 1
		pkt_dircount[id]++
		pkt_hostlist[id] = (pkt_dircount[id] == 1) ? host : pkt_hostlist[id] " " host
	}
	flowkey = id SUBSEP transport SUBSEP host SUBSEP port
	if (!(flowkey in pkt_seen_flow)) {
		pkt_seen_flow[flowkey] = 1
		pkt_conncount[id]++
	}
	ids[id] = 1
	pkt_has[id] = 1
}
END {
	for (id in ids) {
		# Real packet-observed data, when this account has any this
		# probe, replaces the daemon-state's own structural 1-host/
		# 1-flow entry; an account with an active session but no
		# observed packets this window keeps its daemon-derived
		# fallback -- reconciled, never dropped.
		if (pkt_has[id]) {
			print "AGG_DIRECTIONS",  id, pkt_dircount[id]+0, pkt_hostlist[id]
			print "AGG_CONNECTIONS", id, pkt_conncount[id]+0
		} else {
			print "AGG_DIRECTIONS",  id, daemon_dircount[id]+0, daemon_hostlist[id]
			print "AGG_CONNECTIONS", id, daemon_conncount[id]+0
		}
		# Gated on sawClientTraffic (whole-probe), never per-account: an
		# idle account's own fallback would be its full cumulative-
		# since-tunnel-start total, many orders of magnitude larger than
		# any real per-window figure, so a per-account gate would let a
		# handful of quiet-this-round-but-historically-heavy accounts
		# drown out every real observation in the ranking -- live-
		# confirmed this pass. Once the transport leg observed any real
		# client traffic at all this probe, every account's own figure
		# is its real bytes, honestly 0 when it personally moved nothing
		# this window; only a transport leg that produced no
		# CLIENT_TRAFFIC rows fleet-wide falls back to cumulative
		# daemon-state rx/tx for every account uniformly.
		if (sawClientTraffic) {
			print "AGG_TRAFFIC", id, pktIdRx[id]+0, pktIdTx[id]+0
		} else {
			print "AGG_TRAFFIC", id, rxsum[id]+0, txsum[id]+0
		}
	}
	# Fixed shape, two groups -- see SwanActivityAggregate's own header
	# comment for the honest-derivation rules and group-label meaning
	# behind each of these 8 lines. Unsorted here; SwanActivityAggregate's
	# own shell body sorts each group independently by rx+tx descending.
	if (sawClientTraffic) {
		print "AGG_PROTOCOL", "CLIENT_IN", "WireGuard", pktProtoRx["WireGuard"]+0, pktProtoTx["WireGuard"]+0
		print "AGG_PROTOCOL", "CLIENT_IN", "AmneziaWG", pktProtoRx["AmneziaWG"]+0, pktProtoTx["AmneziaWG"]+0
		print "AGG_PROTOCOL", "CLIENT_IN", "IKEv2",     pktProtoRx["IKEv2"]+0,     pktProtoTx["IKEv2"]+0
	} else {
		print "AGG_PROTOCOL", "CLIENT_IN", "WireGuard", protorx["WireGuard"]+0, prototx["WireGuard"]+0
		print "AGG_PROTOCOL", "CLIENT_IN", "AmneziaWG", protorx["AmneziaWG"]+0, prototx["AmneziaWG"]+0
		print "AGG_PROTOCOL", "CLIENT_IN", "IKEv2",     protorx["IKEv2"]+0,     prototx["IKEv2"]+0
	}
	if (sawWanExit) {
		# Real, directly observed WAN-exit figures -- see this file's own
		# header comment above for why this branch is preferred whenever
		# the transport file contributed at least one such row this probe.
		print "AGG_PROTOCOL", "WAN_EXIT", "TCP",       wanTransRx["tcp"]+0,   wanTransTx["tcp"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "UDP",       wanTransRx["udp"]+0,   wanTransTx["udp"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IPv4",      wanFamRx["IPv4"]+0,   wanFamTx["IPv4"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IPv6",      wanFamRx["IPv6"]+0,   wanFamTx["IPv6"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IP(Other, non-TCP, non-UDP)", wanTransRx["other"]+0, wanTransTx["other"]+0
	} else {
		# No WAN_EXIT rows at all this probe (no `wan` interface present
		# on any selected node, or a genuinely empty capture window) --
		# fall back to the old honest approximation derived from each
		# tunnel type's own fixed transport (see this file's own header).
		print "AGG_PROTOCOL", "WAN_EXIT", "TCP",       0, 0
		print "AGG_PROTOCOL", "WAN_EXIT", "UDP",       protorx["WireGuard"]+protorx["AmneziaWG"]+0, prototx["WireGuard"]+prototx["AmneziaWG"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IPv4",      famrx["IPv4"]+0, famtx["IPv4"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IPv6",      famrx["IPv6"]+0, famtx["IPv6"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IP(Other, non-TCP, non-UDP)", protorx["IKEv2"]+0, prototx["IKEv2"]+0
	}
}
