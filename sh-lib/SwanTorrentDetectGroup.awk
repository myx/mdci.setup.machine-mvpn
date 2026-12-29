# Extracted from SwanTorrentDetect.include's own SwanTorrentDetect()
# shell function -- groups SwanTorrentDetectCapture.sh's own raw,
# already-identity-resolved "<login_id>\tDHT_CONFIRMED\t<ip>\t<node>\t<method>"
# / "<login_id>\tHASH:<hex>\t<ip>\t<node>\t<method>" rows into one row per
# account. Invoked as:
#   awk -F'\t' -v OFS='\t' -v ts="<probe-timestamp-utc>" \
#     -f "$MVPN_LIB_DIR/SwanTorrentDetectGroup.awk" torrent-merged.tsv
# Output (stdout), one row per account, unsorted (SwanTorrentDetect's
# own shell body pipes this through `sort` afterwards):
#   <login_id> <ts> <hashes_csv> <distinct_hash_count> <tunnel_ip> <node> <method>
# hashes_csv is empty when only a bare DHT_CONFIRMED, no HASH, was seen
# for that account this round. tunnel_ip/node/method are this account's
# first-seen-this-round values. Columns 4-7 ride along only for the
# --top ranking and the raw (non-report) output in SwanTorrentDetect's
# own shell body -- SwanTorrentReportFormat only ever sees columns 1-3.
$2=="DHT_CONFIRMED" { seen[$1]=1; if (!($1 in tip)) { tip[$1]=$3; node[$1]=$4; meth[$1]=$5 } next }
$2 ~ /^HASH:/ {
	seen[$1]=1
	if (!($1 in tip)) { tip[$1]=$3; node[$1]=$4; meth[$1]=$5 }
	h=substr($2,6)
	key=$1 SUBSEP h
	if (!(key in seenHash)) { seenHash[key]=1; hashcount[$1]++; hashes[$1] = hashes[$1] (hashes[$1]=="" ? "" : ",") h }
}
END {
	for (ip in seen) print ip, ts, hashes[ip], hashcount[ip]+0, tip[ip], node[ip], meth[ip]
}
