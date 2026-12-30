#!/usr/bin/env bash
# Piped over ssh into one node: captures packet headers on the tunnel and wan interfaces for $1 seconds.
# Prints per-login tuples, CLIENT_TRAFFIC rows and WAN_EXIT rows (tab-separated).

set -eu
ACCOUNTS_DIR=/usr/local/etc/vpnmanager/accounts
IFACES=$(ifconfig -l)
CAPTURE_SECS="${1:-20}"

OWN_WAN4=""
OWN_WAN6=""
SSH_PORT=""
WG_PORT=""
AWG_PORT=""
case " $IFACES " in
  *" wan "*)
    OWN_WAN4=$(ifconfig wan 2>/dev/null | awk '/inet /{print $2; exit}')
    OWN_WAN6=$(ifconfig wan 2>/dev/null | awk '/inet6 /{ if ($2 !~ /^fe80/) { print $2; exit } }')
    [ ! -f /usr/local/etc/mvpn/machine.conf ] || SSH_PORT=$(sed -n 's/^mvpnSshPort=//p' /usr/local/etc/mvpn/machine.conf)
    [ ! -f /usr/local/etc/mvpn/wireguard.conf ] || WG_PORT=$(sed -n 's/^mvpnWireguardPort=//p' /usr/local/etc/mvpn/wireguard.conf)
    [ ! -f /usr/local/etc/mvpn/amneziawg.conf ] || AWG_PORT=$(sed -n 's/^mvpnAmneziawgPort=//p' /usr/local/etc/mvpn/amneziawg.conf)
    ;;
esac

command -v perl >/dev/null 2>&1 || { echo "TRANSPORT_CAPTURE_FAIL:no-perl" >&2; exit 1; }

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT

perl -MJSON::PP -e '
  my $dir = shift @ARGV;
  my $out = shift @ARGV;
  my @account = getpwnam("mvpn");
  if (@account) { $) = "$account[3] $account[3]"; $> = $account[2]; }
  opendir(my $dh, $dir) or exit 0;
  my (%wgpriv, %awgpriv, %known);
  while (my $f = readdir($dh)) {
    next unless $f =~ /\.account\.json$/;
    local $/; open(my $fh, "<", "$dir/$f") or next;
    my $data = eval { decode_json(<$fh>) };
    close $fh;
    next unless $data;
    for my $id (keys %$data) {
      my $a = $data->{$id};
      $wgpriv{$id}  = $a->{"wg-private"}  if $a->{"wg-private"};
      $awgpriv{$id} = $a->{"awg-private"} if $a->{"awg-private"};
      $known{$id} = 1;
    }
  }
  if (@account) { $> = 0; $) = "0 0"; }
  open(my $wf, ">", "$out/wg.priv.tsv")  or die $!;
  print $wf "$_\t$wgpriv{$_}\n"  for keys %wgpriv;
  close $wf;
  open(my $af, ">", "$out/awg.priv.tsv") or die $!;
  print $af "$_\t$awgpriv{$_}\n" for keys %awgpriv;
  close $af;
  open(my $kf, ">", "$out/known.tsv") or die $!;
  print $kf "$_\n" for keys %known;
  close $kf;
' "$ACCOUNTS_DIR" "$WORKDIR"

: > "$WORKDIR/wg.pub.tsv"
if [ -s "$WORKDIR/wg.priv.tsv" ] && command -v wg >/dev/null 2>&1; then
  while IFS=$'\t' read -r id priv; do
    pub=$(printf '%s' "$priv" | wg pubkey 2>/dev/null) || continue
    [ -n "$pub" ] && printf '%s\t%s\n' "$pub" "$id" >> "$WORKDIR/wg.pub.tsv"
  done < "$WORKDIR/wg.priv.tsv"
fi
: > "$WORKDIR/awg.pub.tsv"
if [ -s "$WORKDIR/awg.priv.tsv" ] && command -v awg >/dev/null 2>&1; then
  while IFS=$'\t' read -r id priv; do
    pub=$(printf '%s' "$priv" | awg pubkey 2>/dev/null) || continue
    [ -n "$pub" ] && printf '%s\t%s\n' "$pub" "$id" >> "$WORKDIR/awg.pub.tsv"
  done < "$WORKDIR/awg.priv.tsv"
fi

: > "$WORKDIR/ip2id.tsv"

if command -v wg >/dev/null 2>&1; then
  case " $IFACES " in
    *" wg0 "*)
      wg show wg0 dump 2>/dev/null | tail -n +2 | awk -F'\t' '
        FILENAME == ARGV[1] { if (!($1 in loginOf)) loginOf[$1] = $2 ; next ; }
        loginOf[$1] != "" {
          ipCount = split($4, ipList, /[, ]+/)
          for (ipIndex = 1 ; ipIndex <= ipCount ; ipIndex++) { sub(/\/.*/, "", ipList[ipIndex]) ; print ipList[ipIndex] "\t" loginOf[$1] ; }
        }
      ' "$WORKDIR/wg.pub.tsv" - >> "$WORKDIR/ip2id.tsv"
      ;;
  esac
fi

if command -v awg >/dev/null 2>&1; then
  case " $IFACES " in
    *" awg0 "*)
      awg show awg0 dump 2>/dev/null | tail -n +2 | awk -F'\t' '
        FILENAME == ARGV[1] { if (!($1 in loginOf)) loginOf[$1] = $2 ; next ; }
        loginOf[$1] != "" {
          ipCount = split($4, ipList, /[, ]+/)
          for (ipIndex = 1 ; ipIndex <= ipCount ; ipIndex++) { sub(/\/.*/, "", ipList[ipIndex]) ; print ipList[ipIndex] "\t" loginOf[$1] ; }
        }
      ' "$WORKDIR/awg.pub.tsv" - >> "$WORKDIR/ip2id.tsv"
      ;;
  esac
fi

if command -v swanctl >/dev/null 2>&1; then
  swanctl --list-sas 2>/dev/null | perl -e '
    my $knownFile = shift @ARGV;
    my %known;
    if (open(my $kf, "<", $knownFile)) {
      while (<$kf>) { chomp; $known{$_} = 1 if length $_; }
      close $kf;
    }
    while (<STDIN>) {
      if (/remote\s+.([^'"'"']+).\s*\@\s*\S+(?:\s*\[([^\]]*)\])?/) {
        my ($id, $vips) = ($1, $2);
        next unless $known{$id};
        next unless defined $vips && length $vips;
        for my $vip (split(/\s+/, $vips)) {
          (my $bare = $vip) =~ s{/.*$}{};
          print "$bare\t$id\n" if length $bare;
        }
      }
    }
  ' "$WORKDIR/known.tsv" >> "$WORKDIR/ip2id.tsv"
fi

pids=""
for ifc in wg0 awg0 tap0 tap1; do
  case " $IFACES " in
    *" $ifc "*) timeout "$CAPTURE_SECS" tcpdump -n -q -i "$ifc" ip or ip6 > "$WORKDIR/$ifc.pkts" 2>"$WORKDIR/$ifc.pkts.err" & pids="$pids $!:$ifc.pkts" ;;
  esac
done
case " $IFACES " in
  *" wan "*)
    WAN_EXCLUDE="udp port 500 or udp port 4500 or proto 50 or port 655"
    [ -z "$SSH_PORT" ] || WAN_EXCLUDE="$WAN_EXCLUDE or tcp port $SSH_PORT"
    [ -z "$WG_PORT" ] || WAN_EXCLUDE="$WAN_EXCLUDE or udp port $WG_PORT"
    [ -z "$AWG_PORT" ] || WAN_EXCLUDE="$WAN_EXCLUDE or udp port $AWG_PORT"
    timeout "$CAPTURE_SECS" tcpdump -n -q -i wan "(ip or ip6) and not ($WAN_EXCLUDE)" > "$WORKDIR/wan.pkts" 2>"$WORKDIR/wan.pkts.err" &
    pids="$pids $!:wan.pkts"
    ;;
esac
for entry in $pids; do
  pid="${entry%%:*}"; tag="${entry#*:}"
  code=0
  wait "$pid" || code=$?
  if [ "$code" -ne 0 ] && [ "$code" -ne 124 ]; then
    echo "TRANSPORT_CAPTURE_FAIL:$tag:exit=$code:$(cat "$WORKDIR/$tag.err" 2>/dev/null | tr '\n' ' ')" >&2
  fi
done

{
  [ -s "$WORKDIR/wg0.pkts" ]  && awk -v p=WireGuard '{ print p "\t" $0 }' "$WORKDIR/wg0.pkts"
  [ -s "$WORKDIR/awg0.pkts" ] && awk -v p=AmneziaWG '{ print p "\t" $0 }' "$WORKDIR/awg0.pkts"
  [ -s "$WORKDIR/tap0.pkts" ] && awk -v p=IKEv2 '{ print p "\t" $0 }' "$WORKDIR/tap0.pkts"
  [ -s "$WORKDIR/tap1.pkts" ] && awk -v p=IKEv2 '{ print p "\t" $0 }' "$WORKDIR/tap1.pkts"
} 2>/dev/null | perl -e '
  my $mapFile = shift @ARGV;
  my %id;
  if (open(my $mf, "<", $mapFile)) {
    while (<$mf>) { chomp; my ($ip, $loginid) = split /\t/; $id{$ip} = $loginid if defined $loginid; }
    close $mf;
  }
  sub splitAddr {
    my ($tok) = @_;
    return ($tok =~ /^(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+)(?:\.(\d+))?$/) ? ($1, $2 // "") : (undef, undef);
  }
  my (%bytes, %clientTraffic);
  while (<STDIN>) {
    next unless /^(\S+)\t\S+\s+IP6?\s+(\S+)\s+>\s+(\S+):\s*(.*)$/;
    my ($proto, $srcTok, $dstTok, $rest) = ($1, $2, $3, $4);
    my ($srcIp, $srcPort) = splitAddr($srcTok);
    my ($dstIp, $dstPort) = splitAddr($dstTok);
    next unless defined $srcIp && defined $dstIp;
    my $transport = $rest =~ /^tcp\b/ ? "tcp"
                  : $rest =~ /^UDP\b/ ? "udp"
                  : "other";
    my $len = 0;
    if ($rest =~ /^tcp\s+(\d+)/) { $len = $1; }
    elsif ($rest =~ /length\s+(\d+)/) { $len = $1; }
    my ($loginid, $remoteHost, $remotePort, $dir);
    if (exists $id{$srcIp}) {
      ($loginid, $remoteHost, $remotePort, $dir) = ($id{$srcIp}, $dstIp, $dstPort, "rx");
    } elsif (exists $id{$dstIp}) {
      ($loginid, $remoteHost, $remotePort, $dir) = ($id{$dstIp}, $srcIp, $srcPort, "tx");
    } else {
      next; # not attributable to any known account -- e.g. tinc-mesh backbone traffic
    }
    my $key = join("\t", $loginid, $transport, $remoteHost, $remotePort);
    $bytes{$key} += $len;
    my $ckey = join("\t", $loginid, $proto, $dir);
    $clientTraffic{$ckey} += $len;
  }
  for my $key (sort keys %bytes) {
    print "$key\t$bytes{$key}\n";
  }
  for my $ckey (sort keys %clientTraffic) {
    print "CLIENT_TRAFFIC\t$ckey\t$clientTraffic{$ckey}\n";
  }
' "$WORKDIR/ip2id.tsv"

if [ -s "$WORKDIR/wan.pkts" ]; then
  perl -e '
    my ($own4, $own6) = @ARGV;
    my %agg;
    while (<STDIN>) {
      next unless /^\S+\s+(IP6?)\s+(\S+)\s+>\s+(\S+):\s*(.*)$/;
      my ($ipTok, $srcTok, $dstTok, $rest) = ($1, $2, $3, $4);
      my $family = ($ipTok eq "IP6") ? "IPv6" : "IPv4";
      my ($srcIp) = ($srcTok =~ /^(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+)/) ? $1 : $srcTok;
      my ($dstIp) = ($dstTok =~ /^(\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+)/) ? $1 : $dstTok;
      my $dir;
      if (length($own4) && $srcIp eq $own4) { $dir = "tx"; }
      elsif (length($own6) && $srcIp eq $own6) { $dir = "tx"; }
      elsif (length($own4) && $dstIp eq $own4) { $dir = "rx"; }
      elsif (length($own6) && $dstIp eq $own6) { $dir = "rx"; }
      else { next; } # neither side is this wan address -- not this observation window traffic
      my $transport = $rest =~ /^tcp\b/ ? "tcp"
                    : $rest =~ /^UDP\b/ ? "udp"
                    : "other";
      my $len = 0;
      if ($rest =~ /^tcp\s+(\d+)/) { $len = $1; }
      elsif ($rest =~ /length\s+(\d+)/) { $len = $1; }
      $agg{"TRANSPORT\t$transport\t$dir"} += $len;
      $agg{"FAMILY\t$family\t$dir"} += $len;
    }
    for my $key (sort keys %agg) {
      print "WAN_EXIT\t$key\t$agg{$key}\n";
    }
  ' "$OWN_WAN4" "$OWN_WAN6" < "$WORKDIR/wan.pkts"
fi

rm -rf "$WORKDIR"
