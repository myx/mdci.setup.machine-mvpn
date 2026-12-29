#!/usr/bin/env bash
# ssh-piped into one mvpn node by SwanActivityProbe.include's own
# SwanActivityProbe function -- one connection running both
# SwanActivityCapture.sh's (daemon-state) and
# SwanActivityTransportCapture.sh's (transport-capture) bodies as two
# backgrounded subshells, instead of two separate ssh connections. Not
# deployed, not auto-run; needs a fresh human-owner go-ahead each
# invocation. Both standalone scripts stay unchanged and still get piped
# in on their own elsewhere (SwanRuntimeStatus) -- this file is only a third,
# combined ssh payload for SwanActivityProbe's own call path.
#
# Each leg's body below is copied verbatim from its own standalone file
# -- every fix landed there (WAN-exit perl-quoting, tinc-port-655
# exclusion, CLIENT_TRAFFIC per-protocol tagging, identity resolution,
# reduce-before-crossing-the-wire) must be kept in sync manually, since
# this is duplication, not a shared include (same convention
# SwanTorrentDetectCapture.sh already uses for its own identical reason).
#
# Demux contract: each leg's own stdout/stderr, exactly as it would have
# produced standalone, is captured into its own temp file first (never
# interleaved), then replayed between a
# `###MVPN_COMBINED_<LEG>_<STREAM>_BEGIN/END###` sentinel pair once both
# legs finish -- daemon leg's pair first, transport leg's second, on
# both streams (neither leg ever emits a line starting with "###", so no
# collision risk). SwanActivityProbe.include splits this single ssh
# call's combined stdout/stderr back into the same four per-node files
# it always consumed. If this script never reaches its own final emit
# step at all (ssh failure, or the caller's watchdog killing it first),
# NO sentinel appears anywhere -- the caller's signal to report one
# connection-level failure instead of two per-leg ones.
#
# $1 (optional): transport leg's own capture-duration seconds (default
# 20). The daemon leg ignores $1 entirely.
set -eu

_swanCombinedWorkDir=$(mktemp -d)
trap 'rm -rf "$_swanCombinedWorkDir"' EXIT

# ============================================================
# Daemon-state leg -- verbatim body of SwanActivityCapture.sh
# ============================================================
(
set -eu
ACCOUNTS_DIR=/usr/local/etc/vpnmanager/accounts
IFACES=$(ifconfig -l)
NOW=$(date +%s)
# A WG/AWG peer is only "seen this probe" if its own latest-handshake
# falls within this many seconds of now.
ACTIVE_WINDOW_SECS=180

command -v perl >/dev/null 2>&1 || { echo "FLOW_CAPTURE_FAIL:no-perl" >&2; exit 1; }

WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT

# --- account identity maps: pubkey -> login_id (wg, awg), login_id -> exit_node ---
perl -MJSON::PP -e '
  my $dir = shift @ARGV;
  my $out = shift @ARGV;
  # the account folder is of the service and is read as the service: a link there gives nothing of root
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

# --- WireGuard ---
if command -v wg >/dev/null 2>&1; then
  case " $IFACES " in
    *" wg0 "*)
      wg show wg0 dump 2>/dev/null | tail -n +2 | while IFS=$'\t' read -r pubkey _psk endpoint _allowed hs rx tx _keepalive; do
        id=$(awk -F'\t' -v pk="$pubkey" '$1==pk{print $2; exit}' "$WORKDIR/wg.pub.tsv")
        [ -z "$id" ] && continue
        hs=${hs:-0}
        [ "$hs" -eq 0 ] 2>/dev/null && continue
        age=$(( NOW - hs ))
        [ "$age" -lt 0 ] && age=0
        [ "$age" -gt "$ACTIVE_WINDOW_SECS" ] && continue
        case "$endpoint" in
          "(none)"|"") continue ;;
          \[*) family=IPv6; rhost=${endpoint#\[}; rhost=${rhost%%\]:*} ;;
          *)   family=IPv4; rhost=${endpoint%%:*} ;;
        esac
        printf '%s\tWireGuard\t%s\t%s\t%s\t%s\n' "$id" "$family" "$rhost" "${rx:-0}" "${tx:-0}" >> "$WORKDIR/rows.raw.tsv"
      done
      ;;
  esac
fi

# --- AmneziaWG ---
if command -v awg >/dev/null 2>&1; then
  case " $IFACES " in
    *" awg0 "*)
      DUMP_OK=1
      awg show awg0 dump >"$WORKDIR/awg.dump" 2>"$WORKDIR/awg.dump.err" || DUMP_OK=0
      if [ "$DUMP_OK" -eq 1 ] && [ -s "$WORKDIR/awg.dump" ]; then
        tail -n +2 "$WORKDIR/awg.dump" | while IFS=$'\t' read -r pubkey _psk endpoint _allowed hs rx tx _keepalive; do
          id=$(awk -F'\t' -v pk="$pubkey" '$1==pk{print $2; exit}' "$WORKDIR/awg.pub.tsv")
          [ -z "$id" ] && continue
          hs=${hs:-0}
          [ "$hs" -eq 0 ] 2>/dev/null && continue
          age=$(( NOW - hs ))
          [ "$age" -lt 0 ] && age=0
          [ "$age" -gt "$ACTIVE_WINDOW_SECS" ] && continue
          case "$endpoint" in
            "(none)"|"") continue ;;
            \[*) family=IPv6; rhost=${endpoint#\[}; rhost=${rhost%%\]:*} ;;
            *)   family=IPv4; rhost=${endpoint%%:*} ;;
          esac
          printf '%s\tAmneziaWG\t%s\t%s\t%s\t%s\n' "$id" "$family" "$rhost" "${rx:-0}" "${tx:-0}" >> "$WORKDIR/rows.raw.tsv"
        done
      else
        # `dump` unsupported on this build -- `transfer` alone exposes no
        # endpoint/handshake, so probe-time connectivity can't be
        # honestly established. Excluded entirely rather than fabricated.
        echo "FLOW_CAPTURE_NOTE:awg-dump-unsupported-rows-excluded" >&2
      fi
      ;;
  esac
fi

# --- IKEv2 (strongSwan) ---
# EAP identity is normally the login_id verbatim, but some client configs
# fall back to their own address as the IKE identity -- validate $id
# against the known account-id set (exit.tsv) and drop the row entirely
# rather than leak a raw IP as an "id".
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
        # strip the trailing "[port]" strongSwan appends, so $host is a
        # bare address -- unique-host counting downstream depends on this.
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

# --- join against exit-node map, emit final contract ---
awk -F'\t' -v OFS='\t' '
  NR==FNR { exitn[$1]=$2; next }
  { e = ($1 in exitn) ? exitn[$1] : "unknown"
    print $1,$2,$3,e,$4,$5,$6 }
' "$WORKDIR/exit.tsv" "$WORKDIR/rows.raw.tsv"
) > "$_swanCombinedWorkDir/daemon.out" 2>"$_swanCombinedWorkDir/daemon.err" &
_swanDaemonPid=$!

# ============================================================
# Transport-capture leg -- verbatim body of
# SwanActivityTransportCapture.sh ($1 inherited from this script's own
# positional params -- a subshell sees its parent's unless it reassigns
# them, which this leg never does)
# ============================================================
(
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

# --- account identity maps: pubkey -> login_id (wg, awg), known login_ids ---
perl -MJSON::PP -e '
  my $dir = shift @ARGV;
  my $out = shift @ARGV;
  # the account folder is of the service and is read as the service: a link there gives nothing of root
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

# --- tunnel-ip -> login_id map, the join key the capture parse below uses ---
: > "$WORKDIR/ip2id.tsv"

if command -v wg >/dev/null 2>&1; then
  case " $IFACES " in
    *" wg0 "*)
      wg show wg0 dump 2>/dev/null | tail -n +2 | while IFS=$'\t' read -r pubkey _psk _endpoint allowed _hs _rx _tx _keepalive; do
        id=$(awk -F'\t' -v pk="$pubkey" '$1==pk{print $2; exit}' "$WORKDIR/wg.pub.tsv")
        [ -z "$id" ] && continue
        ip="${allowed%%/*}"
        ip="${ip%%,*}"
        [ -n "$ip" ] && printf '%s\t%s\n' "$ip" "$id" >> "$WORKDIR/ip2id.tsv"
      done
      ;;
  esac
fi

if command -v awg >/dev/null 2>&1; then
  case " $IFACES " in
    *" awg0 "*)
      awg show awg0 dump 2>/dev/null | tail -n +2 | while IFS=$'\t' read -r pubkey _psk _endpoint allowed _hs _rx _tx _keepalive; do
        id=$(awk -F'\t' -v pk="$pubkey" '$1==pk{print $2; exit}' "$WORKDIR/awg.pub.tsv")
        [ -z "$id" ] && continue
        ip="${allowed%%/*}"
        ip="${ip%%,*}"
        [ -n "$ip" ] && printf '%s\t%s\n' "$ip" "$id" >> "$WORKDIR/ip2id.tsv"
      done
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
        # split(/\s+/, ...), never split(" ", ...): a literal single-quoted
        # space argument here would close-then-reopen this already-
        # single-quoted bash perl -e string, truncating the program.
        for my $vip (split(/\s+/, $vips)) {
          (my $bare = $vip) =~ s{/.*$}{};
          print "$bare\t$id\n" if length $bare;
        }
      }
    }
  ' "$WORKDIR/known.tsv" >> "$WORKDIR/ip2id.tsv"
fi

# --- bounded parallel packet capture, headers/addresses only ---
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

# --- parse tunnel-interface packet headers, join against ip2id.tsv, sum bytes per tuple ---
# Each file is tagged with its own tunnel protocol before being merged
# -- see SwanActivityTransportCapture.sh's own header for why (a merged
# packet line otherwise carries no trace of which interface produced
# it). tap0 and tap1 both carry IKEv2 client traffic.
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
    return ($tok =~ /^(.+)\.(\d+)$/) ? ($1, $2) : (undef, undef);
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
      # source is the account own tunnel address -- a packet arriving
      # from the peer, same direction sense as the daemon own rx counter
      ($loginid, $remoteHost, $remotePort, $dir) = ($id{$srcIp}, $dstIp, $dstPort, "rx");
    } elsif (exists $id{$dstIp}) {
      # destination is the account own tunnel address -- a packet
      # heading toward the peer, same direction sense as the daemon own
      # tx counter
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

# --- parse wan-interface packet headers, direction by own-address match, sum bytes per (dimension, category, direction) ---
if [ -s "$WORKDIR/wan.pkts" ]; then
  perl -e '
    my ($own4, $own6) = @ARGV;
    my %agg;
    while (<STDIN>) {
      next unless /^\S+\s+(IP6?)\s+(\S+)\s+>\s+(\S+):\s*(.*)$/;
      my ($ipTok, $srcTok, $dstTok, $rest) = ($1, $2, $3, $4);
      my $family = ($ipTok eq "IP6") ? "IPv6" : "IPv4";
      my ($srcIp) = ($srcTok =~ /^(.+)\.\d+$/) ? $1 : $srcTok;
      my ($dstIp) = ($dstTok =~ /^(.+)\.\d+$/) ? $1 : $dstTok;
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
) > "$_swanCombinedWorkDir/transport.out" 2>"$_swanCombinedWorkDir/transport.err" &
_swanTransportPid=$!

# ============================================================
# Wait for both legs, then emit the demuxable combined stream.
# `|| true` on both waits: either leg may legitimately exit nonzero
# (e.g. the no-perl guard, or a killed tcpdump) -- under `set -e` an
# unguarded `wait` on a nonzero-exiting job would abort this script
# before it ever reaches the emit step below.
# ============================================================
wait "$_swanDaemonPid" 2>/dev/null || true
wait "$_swanTransportPid" 2>/dev/null || true

echo "###MVPN_COMBINED_DAEMON_STDOUT_BEGIN###"
cat "$_swanCombinedWorkDir/daemon.out"
echo "###MVPN_COMBINED_DAEMON_STDOUT_END###"
echo "###MVPN_COMBINED_TRANSPORT_STDOUT_BEGIN###"
cat "$_swanCombinedWorkDir/transport.out"
echo "###MVPN_COMBINED_TRANSPORT_STDOUT_END###"

echo "###MVPN_COMBINED_DAEMON_STDERR_BEGIN###" >&2
cat "$_swanCombinedWorkDir/daemon.err" >&2
echo "###MVPN_COMBINED_DAEMON_STDERR_END###" >&2
echo "###MVPN_COMBINED_TRANSPORT_STDERR_BEGIN###" >&2
cat "$_swanCombinedWorkDir/transport.err" >&2
echo "###MVPN_COMBINED_TRANSPORT_STDERR_END###" >&2
