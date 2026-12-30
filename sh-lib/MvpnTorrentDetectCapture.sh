#!/usr/bin/env bash
# Piped over ssh into one node: watches UDP on the tunnel interfaces for $1 seconds for DHT messages.
# Prints: login DHT_CONFIRMED|HASH:<hex> tunnel-ip node method (tab-separated).

set -eu
ACCOUNTS_DIR=/usr/local/etc/vpnmanager/accounts
IFACES=$(ifconfig -l)
WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT
CAPTURE_SECS="${1:-50}"
NODE="$(hostname)"

command -v perl >/dev/null 2>&1 || { echo "CAPTURE_FAIL:no-perl" >&2; exit 1; }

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
          for (ipIndex = 1 ; ipIndex <= ipCount ; ipIndex++) { sub(/\/.*/, "", ipList[ipIndex]) ; print ipList[ipIndex] "\t" loginOf[$1] "\tWG key match" ; }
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
          for (ipIndex = 1 ; ipIndex <= ipCount ; ipIndex++) { sub(/\/.*/, "", ipList[ipIndex]) ; print ipList[ipIndex] "\t" loginOf[$1] "\tAWG key match" ; }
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
          print "$bare\t$id\tIKEv2 EAP identity\n" if length $bare;
        }
      }
    }
  ' "$WORKDIR/known.tsv" >> "$WORKDIR/ip2id.tsv"
fi

PARSE_PERL='
    my $mapFile = shift @ARGV;
    my $node = shift @ARGV;
    my (%id, %method);
    if (open(my $mf, "<", $mapFile)) {
      while (<$mf>) { chomp; my ($ip, $loginid, $m) = split /\t/; $id{$ip} = $loginid if defined $loginid; $method{$ip} = $m if defined $m; }
      close $mf;
    }
    my ($cur_ip, $hex) = ("", "");
    sub flush {
      my $bytes = $hex; $hex = "";
      return unless $cur_ip && $bytes;
      return unless exists $id{$cur_ip}; # unresolved -- never guessed/reported by bare IP
      my $loginid = $id{$cur_ip};
      my $m = $method{$cur_ip} // "";
      my $bin = pack("H*", $bytes);
      print "$loginid\tDHT_CONFIRMED\t$cur_ip\t$node\t$m\n" if $bin =~ /find_node|get_peers|announce_peer/;
      if ($bin =~ /9:info_hash20:(.{20})/s) { print "$loginid\tHASH:" . unpack("H*", $1) . "\t$cur_ip\t$node\t$m\n"; }
    }
    while (<STDIN>) {
      if (/^\d\d:\d\d:\d\d\.\d+ IP6? /) {
        flush(); $cur_ip = "";
        if (/ IP6? (\S+) > (\S+): /) {
          my ($src, $dst) = ($1, $2);
          s/\.\d+$// for $src, $dst;
          $cur_ip = exists $id{$src} ? $src : $dst;
        }
        next;
      }
      if (/^\s*0x[0-9a-f]+:\s+((?:[0-9a-f]{2,4}\s+)+)/i) { (my $h = $1) =~ s/\s+//g; $hex .= $h; }
    }
    flush();
'

pids=""
if command -v perl >/dev/null 2>&1; then
  for ifc in wg0 awg0 tap0 tap1; do
    case " $IFACES " in
      *" $ifc "*)
        ( set +e
          timeout "$CAPTURE_SECS" tcpdump -xx -n -l -i "$ifc" udp 2>"$WORKDIR/$ifc.dht.err" \
            | perl -e "$PARSE_PERL" "$WORKDIR/ip2id.tsv" "$NODE" > "$WORKDIR/$ifc.dht.parsed"
          echo "${PIPESTATUS[*]}" > "$WORKDIR/$ifc.dht.captureExit" ) &
        pids="$pids $!:$ifc.dht"
        ;;
    esac
  done
fi
for entry in $pids; do
  pid="${entry%%:*}"; tag="${entry#*:}"
  wait "$pid" 2>/dev/null || true
  code=1 parseCode=1
  read -r code parseCode < "$WORKDIR/$tag.captureExit" || :
  if { [ "$code" -ne 0 ] && [ "$code" -ne 124 ]; } || [ "$parseCode" -ne 0 ]; then
    echo "CAPTURE_FAIL:$tag:exit=$code,$parseCode:$(cat "$WORKDIR/$tag.err" 2>/dev/null | tr '\n' ' ')" >&2
  fi
done

cat "$WORKDIR"/*.dht.parsed 2>/dev/null | sort -u

rm -rf "$WORKDIR"
