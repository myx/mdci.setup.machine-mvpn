# mvpn-awg-peer.awk - takes -v pool=<address/prefix> and one address on stdin.
# Exits 0 where the input is that one line and it is an IPv4 /32 inside the pool.
function blockOf(addressText, octetList) {
	if (split(addressText, octetList, ".") != 4 || octetList[1] > 255 || octetList[2] > 255 || octetList[3] > 255 || octetList[4] > 255) return -1
	return int((((octetList[1] * 256 + octetList[2]) * 256 + octetList[3]) * 256 + octetList[4]) / blockSize)
}
BEGIN { split(pool, poolParts, "/") ; blockSize = 2 ^ (32 - poolParts[2]) ; poolBlock = blockOf(poolParts[1]) ; }
pool != "" && /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/32$/ && blockOf(substr($0, 1, length($0) - 3)) == poolBlock { inPool++ ; }
END { exit !(NR == 1 && inPool == 1) ; }
