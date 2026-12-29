# Extracted from SwanActivityProbe.include's own SwanActivityReportFormat()
# shell function -- its "Most Hosts" section, reducing one account's own
# space-separated list of actually observed hosts (AGG_DIRECTIONS's own
# 4th field) into per-network-prefix frequency counts. Invoked as:
#   awk -v hosts="<space-separated host list>" -f "$MVPN_LIB_DIR/SwanActivityHostPrefix.awk"
#
# IPv4 host -> its /16 ("A.B.0.0/16"); IPv6 host (contains ":") -> its
# /56 -- the first 3 colon-groups in full (48 bits) plus the top 8 bits
# of the 4th group, zero-padded ("G1:G2:G3:XX00::/56") -- per the
# human-owner's own settled spec (IPv4/16, IPv6/56), superseding this
# file's own earlier /48 convention. Each kept colon-group is zero-padded
# to 4 hex digits first (a compressed/short group like "8d3" is really
# "08d3" -- truncating it unpadded would silently take the wrong byte),
# then only the top 2 hex digits (top byte) of the 4th group survive,
# with the low byte forced to "00" to mark it masked.
#
# KNOWN GAP, not fixed here: this does not expand "::" compression, so
# an address using it (e.g. "::1", "2001:db8::1") will not resolve to
# the intended prefix -- same simplification this file's own earlier
# /48 version already carried.
#
# Output: one "<count>\t<prefix>" line per distinct prefix observed,
# unsorted -- the caller pipes through sort/head/cut for the top-10
# ranking, same as this package's other aggregate awk files (e.g.
# SwanTorrentDetectGroup.awk) leave their own callers to do.
BEGIN {
	n = split(hosts, list, " ")
	for (i = 1; i <= n; i++) {
		host = list[i]
		if (host == "") continue
		if (index(host, ":") > 0) {
			split(host, g, ":")
			g4 = (4 in g) ? g[4] : "0"
			while (length(g4) < 4) g4 = "0" g4
			prefix = g[1] ":" g[2] ":" g[3] ":" substr(g4, 1, 2) "00::/56"
		} else {
			split(host, o, ".")
			prefix = o[1] "." o[2] ".0.0/16"
		}
		count[prefix]++
	}
	for (p in count) print count[p] "\t" p
}
