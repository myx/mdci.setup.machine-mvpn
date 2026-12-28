# mvpn-reload.awk - takes a certificate chain and -v filePrefix=<path>. Writes each
# certificate to a file of its own, the prefix and its two-digit place in the chain.
/^-----BEGIN CERTIFICATE-----/ { certIndex++ ; }
certIndex { print > ( filePrefix sprintf( "%02d", certIndex ) ) ; }
