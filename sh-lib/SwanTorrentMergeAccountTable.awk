# Extracted from SwanTorrentDetect.include's own SwanTorrentDetect()
# shell function -- its --monitor persistence step. Merges this round's
# per-account (resolved login_id) rows into the persisted
# account-table.tsv: an account not seen this round keeps its prior
# last-seen/hashes untouched; an account seen this round gets this
# round's timestamp, and its hash set becomes the union of old+new (same
# seenHash dedup idiom as SwanTorrentDetectGroup.awk, extended across
# old+new instead of within one round). Invoked as:
#   awk -F'\t' -v OFS='\t' -f "$MVPN_LIB_DIR/SwanTorrentMergeAccountTable.awk" \
#     account-table.tsv torrent-agg.tsv
# (first operand: the persisted table, NR==FNR while reading it; second
# operand: this round's own fresh rows.)
NR==FNR {
	ip=$1; oldts[ip]=$2; known[ip]=1
	n=split($3, hs, ",")
	for (i=1;i<=n;i++) if (hs[i]!="") { key=ip SUBSEP hs[i]; if (!(key in seenHash)) { seenHash[key]=1; hashes[ip]=(hashes[ip]=="" ? hs[i] : hashes[ip]","hs[i]) } }
	next
}
{
	ip=$1; newts[ip]=$2; known[ip]=1
	n=split($3, hs, ",")
	for (i=1;i<=n;i++) if (hs[i]!="") { key=ip SUBSEP hs[i]; if (!(key in seenHash)) { seenHash[key]=1; hashes[ip]=(hashes[ip]=="" ? hs[i] : hashes[ip]","hs[i]) } }
}
END {
	for (ip in known) print ip, (ip in newts ? newts[ip] : oldts[ip]), hashes[ip]
}
