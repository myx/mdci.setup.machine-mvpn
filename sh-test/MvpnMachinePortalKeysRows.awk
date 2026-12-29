# Prints the provides rows of one project as the system context gives them merged:
# "<project> <declaring project> <row>", in the order of the sequence of the project.
# Takes the index file BuildSingleIndex.awk made, and -v wantProject=<project>.
index($0, "PRJ-PRV-") == 1 {
	rowText = substr($0, 9) ; sub(/=/, " ", rowText) ; gsub(/\\:/, ":", rowText)
	partCount = split(rowText, rowParts)
	for (partNo = 2 ; partNo <= partCount ; partNo++) ownRows[rowParts[1]] = ownRows[rowParts[1]] rowParts[partNo] "\n"
}
index($0, "PRJ-SEQ-" wantProject "=") == 1 { sequenceText = substr($0, index($0, "=") + 1) }
END {
	depCount = split(sequenceText, depList)
	for (depNo = 1 ; depNo <= depCount ; depNo++) {
		rowCount = split(ownRows[depList[depNo]], rowList, "\n")
		for (rowNo = 1 ; rowNo < rowCount ; rowNo++) print wantProject " " depList[depNo] " " rowList[rowNo]
	}
}
