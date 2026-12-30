# Takes -v hosts="<addresses>", prints one unsorted "<count>\t<prefix>" row for each /16 (IPv4) or /56 (IPv6).
# With -v rankRows=1 it takes tab-separated AGG rows instead, and prints for each AGG_DIRECTIONS row
# "<prefix count>\t<host count>\t<login>\t<hosts>".
function hostPrefix(hostName) {
		if (index(hostName, ":") > 0) {
			# "::" stands for the zero groups that bring the address to eight
			headText = hostName ; tailText = ""
			gapStart = index(hostName, "::")
			if (gapStart > 0) {
				headText = substr(hostName, 1, gapStart - 1)
				tailText = substr(hostName, gapStart + 2)
			}
			headCount = split(headText, headList, ":")
			tailCount = split(tailText, tailList, ":")
			for (groupIndex = 1; groupIndex <= 4; groupIndex++) {
				groupText = ""
				if (groupIndex <= headCount) groupText = headList[groupIndex]
				else if (groupIndex > 8 - tailCount) groupText = tailList[groupIndex - 8 + tailCount]
				while (length(groupText) < 4) groupText = "0" groupText
				groupList[groupIndex] = groupText
			}
			prefixText = groupList[1] ":" groupList[2] ":" groupList[3] ":" substr(groupList[4], 1, 2) "00::/56"
		} else {
			split(hostName, octetList, ".")
			prefixText = octetList[1] "." octetList[2] ".0.0/16"
		}
		return prefixText
}
BEGIN {
	if (rankRows) { FS = "\t" }
	else {
		hostCount = split(hosts, hostList, " ")
		for (hostIndex = 1; hostIndex <= hostCount; hostIndex++) prefixHits[hostPrefix(hostList[hostIndex])]++
		for (prefixText in prefixHits) print prefixHits[prefixText] "\t" prefixText
		exit
	}
}
$1 == "AGG_DIRECTIONS" && $2 != "" {
	split("", rowPrefixes) ; prefixCount = 0
	hostCount = split($4, hostList, " ")
	for (hostIndex = 1; hostIndex <= hostCount; hostIndex++) {
		prefixText = hostPrefix(hostList[hostIndex])
		if (!(prefixText in rowPrefixes)) { rowPrefixes[prefixText] = 1 ; prefixCount++ }
	}
	print prefixCount "\t" $3 "\t" $2 "\t" $4
}
