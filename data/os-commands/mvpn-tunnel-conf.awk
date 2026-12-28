# mvpn-tunnel-conf.awk - takes -v pool=<address/prefix> and the peers file of the manager.
# Prints it, and exits 1 at the first line that is not of a peer inside the pool.
function blockOf(addressText, octetList) {
	if (split(addressText, octetList, ".") != 4 || octetList[1] > 255 || octetList[2] > 255 || octetList[3] > 255 || octetList[4] > 255) return -1
	return int((((octetList[1] * 256 + octetList[2]) * 256 + octetList[3]) * 256 + octetList[4]) / blockSize)
}
BEGIN { split(pool, poolParts, "/") ; blockSize = 2 ^ (32 - poolParts[2]) ; poolBlock = blockOf(poolParts[1]) ; }
{ peerLine = $0 ; disabledLine = sub(/^#! /, "", peerLine) ; }
$0 == "" || $0 == "#!" || peerLine ~ /^#[A-Za-z0-9][A-Za-z0-9._@-]*$/ { print ; next ; }
$0 == "[Interface]" && !inPeer { next ; }
peerLine == "[Peer]" { if (!disabledLine) inPeer = 1 ; print ; next ; }
# "PublicKey = " and a key of 44
(inPeer || disabledLine) && peerLine ~ /^PublicKey = [A-Za-z0-9+\/]+=$/ && length(peerLine) == 56 { print ; next ; }
# the address stands between "AllowedIPs = " and "/32"
(inPeer || disabledLine) && peerLine ~ /^AllowedIPs = [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/32$/ && blockOf(substr(peerLine, 14, length(peerLine) - 16)) == poolBlock { print ; next ; }
{ exit 1 ; }
