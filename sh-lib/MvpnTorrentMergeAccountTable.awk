# Takes the kept account table, then this round: keeps every login, adds the new hashes and time.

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
