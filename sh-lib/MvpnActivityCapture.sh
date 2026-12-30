#!/usr/bin/env bash
# Piped over ssh into one node: one row for each peer or SA the tunnel daemons show as active now.
# Prints: login protocol family exit-node remote-host rx-bytes tx-bytes (tab-separated).

set -eu
ACCOUNTS_DIR=/usr/local/etc/vpnmanager/accounts
IFACES=$(ifconfig -l)
NOW=$(date +%s)
ACTIVE_WINDOW_SECS=180

command -v perl >/dev/null 2>&1 || { echo "FLOW_CAPTURE_FAIL:no-perl" >&2; exit 1; }

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT
# perl writes nothing where there is no accounts folder, and the last awk reads this file
: > "$WORKDIR/exit.tsv"

perl -MJSON::PP -e '
  my $dir = shift @ARGV;
  my $out = shift @ARGV;
  my @account = getpwnam("mvpn");
  if (@account) { $) = "$account[3] $account[3]"; $> = $account[2]; }
  opendir(my $dh, $dir) or exit 0;
  my (%wgpriv, %awgpriv, %exit);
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
      $exit{$id}    = $a->{"exit-node"} // "unknown";
    }
  }
  if (@account) { $> = 0; $) = "0 0"; }
  open(my $wf, ">", "$out/wg.priv.tsv")  or die $!;
  print $wf "$_\t$wgpriv{$_}\n"  for keys %wgpriv;
  close $wf;
  open(my $af, ">", "$out/awg.priv.tsv") or die $!;
  print $af "$_\t$awgpriv{$_}\n" for keys %awgpriv;
  close $af;
  open(my $ef, ">", "$out/exit.tsv") or die $!;
  print $ef "$_\t$exit{$_}\n" for keys %exit;
  close $ef;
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

: > "$WORKDIR/rows.raw.tsv"

if command -v wg >/dev/null 2>&1; then
  case " $IFACES " in
    *" wg0 "*)
      wg show wg0 dump 2>/dev/null | tail -n +2 | awk -F'\t' -v nowSecs="$NOW" -v windowSecs="$ACTIVE_WINDOW_SECS" '
        FILENAME == ARGV[1] { if (!($1 in loginOf)) loginOf[$1] = $2 ; next ; }
        loginOf[$1] == "" || $5 + 0 == 0 || nowSecs - $5 > windowSecs || $3 == "(none)" || $3 == "" { next ; }
        { hostFamily = "IPv4" ; remoteHost = $3 ; endMark = ":" ; }
        $3 ~ /^\[/ { hostFamily = "IPv6" ; remoteHost = substr($3, 2) ; endMark = "]:" ; }
        { if (endAt = index(remoteHost, endMark)) remoteHost = substr(remoteHost, 1, endAt - 1) ; }
        { print loginOf[$1] "\tWireGuard\t" hostFamily "\t" remoteHost "\t" ($6 == "" ? 0 : $6) "\t" ($7 == "" ? 0 : $7) ; }
      ' "$WORKDIR/wg.pub.tsv" - >> "$WORKDIR/rows.raw.tsv"
      ;;
  esac
fi

if command -v awg >/dev/null 2>&1; then
  case " $IFACES " in
    *" awg0 "*)
      DUMP_OK=1
      awg show awg0 dump >"$WORKDIR/awg.dump" 2>"$WORKDIR/awg.dump.err" || DUMP_OK=0
      if [ "$DUMP_OK" -eq 1 ] && [ -s "$WORKDIR/awg.dump" ]; then
        tail -n +2 "$WORKDIR/awg.dump" | awk -F'\t' -v nowSecs="$NOW" -v windowSecs="$ACTIVE_WINDOW_SECS" '
          FILENAME == ARGV[1] { if (!($1 in loginOf)) loginOf[$1] = $2 ; next ; }
          loginOf[$1] == "" || $5 + 0 == 0 || nowSecs - $5 > windowSecs || $3 == "(none)" || $3 == "" { next ; }
          { hostFamily = "IPv4" ; remoteHost = $3 ; endMark = ":" ; }
          $3 ~ /^\[/ { hostFamily = "IPv6" ; remoteHost = substr($3, 2) ; endMark = "]:" ; }
          { if (endAt = index(remoteHost, endMark)) remoteHost = substr(remoteHost, 1, endAt - 1) ; }
          { print loginOf[$1] "\tAmneziaWG\t" hostFamily "\t" remoteHost "\t" ($6 == "" ? 0 : $6) "\t" ($7 == "" ? 0 : $7) ; }
        ' "$WORKDIR/awg.pub.tsv" - >> "$WORKDIR/rows.raw.tsv"
      else
        echo "FLOW_CAPTURE_NOTE:awg-dump-unsupported-rows-excluded" >&2
      fi
      ;;
  esac
fi

if command -v swanctl >/dev/null 2>&1; then
  swanctl --list-sas 2>/dev/null | perl -e '
    my $knownFile = shift @ARGV;
    my %known;
    if (open(my $kf, "<", $knownFile)) {
      while (<$kf>) { chomp; my ($kid) = split /\t/; $known{$kid} = 1 if defined $kid && length $kid; }
      close $kf;
    }
    my ($id, $host, $bytes_in, $bytes_out, $family) = ("", "", 0, 0, "IPv4");
    sub flush {
      return unless $id && $host;
      unless ($known{$id}) {
        print STDERR "FLOW_CAPTURE_NOTE:ikev2-unresolved-identity-excluded:$id\n";
        return;
      }
      print "$id\tIKEv2\t$family\t$host\t$bytes_in\t$bytes_out\n" if $bytes_in || $bytes_out;
    }
    while (<STDIN>) {
      if (/^\S.*ESTABLISHED, IKEv2/) { flush(); ($id,$host,$bytes_in,$bytes_out,$family)=("","",0,0,"IPv4"); next; }
      if (/remote\s+.([^'"'"']+). \@ (\S+)/) {
        $id = $1; $host = $2;
        $host =~ s/\[\d+\]$//;
        $family = ($host =~ /:/) ? "IPv6" : "IPv4";
        next;
      }
      if (/^\s*in\s+\S+,\s*(\d+) bytes/) { $bytes_in += $1; next; }
      if (/^\s*out\s+\S+,\s*(\d+) bytes/) { $bytes_out += $1; next; }
    }
    flush();
  ' "$WORKDIR/exit.tsv" >> "$WORKDIR/rows.raw.tsv"
fi

awk -F'\t' -v OFS='\t' '
  NR==FNR { exitn[$1]=$2; next }
  { e = ($1 in exitn) ? exitn[$1] : "unknown"
    print $1,$2,$3,e,$4,$5,$6 }
' "$WORKDIR/exit.tsv" "$WORKDIR/rows.raw.tsv"
