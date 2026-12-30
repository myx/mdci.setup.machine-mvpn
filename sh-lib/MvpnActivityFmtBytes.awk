# Takes -v b=<bytes>, prints "<N.N> <unit>".

BEGIN {
	split("B KB MB GB TB", u, " ")
	i = 1
	while (b >= 1024 && i < 5) { b /= 1024; i++ }
	printf "%.1f %s", b, u[i]
}
