# Takes -v ts=<time> and the capture rows, prints one unsorted row a login:
# login time hashes hash-count tunnel-ip node method.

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
