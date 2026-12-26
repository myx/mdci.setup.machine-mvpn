# Extracted from SwanActivityProbe.include's own SwanActivityReportFormat()
# shell function -- its _swanActivityFmtBytes() namespaced helper.
# Invoked as:
#   awk -v b="<bytes>" -f "$SWAN_LIB_DIR/SwanActivityFmtBytes.awk"
# Formats a byte count as "<N.N> <unit>", stepping B -> KB -> MB -> GB -> TB.
BEGIN {
	split("B KB MB GB TB", u, " ")
	i = 1
	while (b >= 1024 && i < 5) { b /= 1024; i++ }
	printf "%.1f %s", b, u[i]
}
