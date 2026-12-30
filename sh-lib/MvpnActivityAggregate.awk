# Ranks one probe: daemon rows (node login protocol family exit-node host rx tx), then optional
# packet rows (login transport host port bytes, CLIENT_TRAFFIC, WAN_EXIT). Prints unsorted AGG_* rows.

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
	if (NF < 5) next
	sawClientTraffic = 1
	id = $2; proto = $3; dir = $4; b = $5+0
	if (dir == "rx") { pktProtoRx[proto] += b; pktIdRx[id] += b; } else { pktProtoTx[proto] += b; pktIdTx[id] += b; }
	ids[id] = 1
	next
}
$1 == "WAN_EXIT" {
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
		if (pkt_has[id]) {
			print "AGG_DIRECTIONS",  id, pkt_dircount[id]+0, pkt_hostlist[id]
			print "AGG_CONNECTIONS", id, pkt_conncount[id]+0
		} else {
			print "AGG_DIRECTIONS",  id, daemon_dircount[id]+0, daemon_hostlist[id]
			print "AGG_CONNECTIONS", id, daemon_conncount[id]+0
		}
		if (sawClientTraffic) {
			print "AGG_TRAFFIC", id, pktIdRx[id]+0, pktIdTx[id]+0
		} else {
			print "AGG_TRAFFIC", id, rxsum[id]+0, txsum[id]+0
		}
	}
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
		print "AGG_PROTOCOL", "WAN_EXIT", "TCP",       wanTransRx["tcp"]+0,   wanTransTx["tcp"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "UDP",       wanTransRx["udp"]+0,   wanTransTx["udp"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IPv4",      wanFamRx["IPv4"]+0,   wanFamTx["IPv4"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IPv6",      wanFamRx["IPv6"]+0,   wanFamTx["IPv6"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IP(Other, non-TCP, non-UDP)", wanTransRx["other"]+0, wanTransTx["other"]+0
	} else {
		print "AGG_PROTOCOL", "WAN_EXIT", "TCP",       0, 0
		print "AGG_PROTOCOL", "WAN_EXIT", "UDP",       protorx["WireGuard"]+protorx["AmneziaWG"]+0, prototx["WireGuard"]+prototx["AmneziaWG"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IPv4",      famrx["IPv4"]+0, famtx["IPv4"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IPv6",      famrx["IPv6"]+0, famtx["IPv6"]+0
		print "AGG_PROTOCOL", "WAN_EXIT", "IP(Other, non-TCP, non-UDP)", protorx["IKEv2"]+0, prototx["IKEv2"]+0
	}
}
