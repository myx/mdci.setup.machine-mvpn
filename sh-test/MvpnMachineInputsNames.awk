# Prints the MVPN_ input names a fragment reads, one a line, unsorted.
# Takes fragment files as arguments; a name is read where it is expanded with $ or listed in a for loop.
{
	restText = $0
	gsub(/@MVPN_[A-Z0-9_]*@/, "", restText)
	while (match(restText, /\$\{?MVPN_[A-Z0-9_]+/)) {
		readName = substr(restText, RSTART, RLENGTH)
		sub(/^\$?\{?/, "", readName)
		readNameSet[readName] = 1
		restText = substr(restText, RSTART + RLENGTH)
	}
	if (restText ~ /^for [A-Za-z]+ in .* ; do$/) {
		sub(/^for [A-Za-z]+ in /, "", restText)
		sub(/ ; do$/, "", restText)
		wordCount = split(restText, wordList, " ")
		for (wordIndex = 1; wordIndex <= wordCount; wordIndex++) {
			sub(/:.*$/, "", wordList[wordIndex])
			if (wordList[wordIndex] ~ /^MVPN_/) readNameSet[wordList[wordIndex]] = 1
		}
	}
}
END {
	for (readName in readNameSet) print readName
}
