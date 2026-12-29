#!/usr/bin/env bash
# ssh-piped into one mvpn node -- by SwanActivityProbe.include (alongside
# SwanActivityCapture.sh) and by SwanActivityCombinedCapture.sh. Not
# deployed, not auto-run; needs a fresh human-owner go-ahead each
# invocation.
#
# Real, timed tcpdump capture (headers/addresses only, no payload byte
# ever read) on every present tunnel interface (wg0, awg0, tap0, tap1 --
# tap0/tap1 both carry IKEv2 client traffic) for CAPTURE_SECS seconds,
# deriving real per-window distinct-peer/flow/byte observations instead
# of SwanActivityCapture.sh's own instantaneous daemon-state read (which
# structurally yields exactly 1 host/1 flow per active tunnel).
#
# Account attribution (tunnel IP -> login_id) is a derived join key here,
# never a freestanding credential: an account is never named by its
# tunnel IP alone -- WireGuard/AmneziaWG via exact pubkey
# match against wg/awg show <iface> dump's own AllowedIPs; IKEv2 via
# swanctl --list-sas's own virtual-IP list, validated against the real
# account-id set before being trusted. A packet resolving through
# neither map (e.g. tinc-mesh backbone traffic sharing a tap interface
# with decrypted IKEv2 traffic) is dropped, never guessed at.
#
# Second, independent leg: also captures on `wan` (this node's real
# internet-facing NIC, renamed by install) to observe de-tunneled client
# traffic post-NAT. Per-account attribution is NOT possible on this leg
# -- ipfw's own NAT collapses every account's tunnel address onto this
# node's one public address before the packet is on the wire -- so it
# emits fleet-node-scoped totals only (by transport, by family), never a
# per-account tuple. Direction (rx/tx) is derived from which side of
# each packet is this node's own `wan` address (a reliable test, not a
# guess, since NAT guarantees this node is one real endpoint). The
# capture filter excludes this node's own CLIENT-ENTRANCE traffic
# (WG/IKEv2/AWG terminating here), management ssh, and its
# own tinc-mesh backbone (tcp+udp port 655 both v4/v6 -- omitting this
# let mesh chatter dominate and contaminate "By Protocol"'s WAN-EXIT
# figures; confirmed live, now fixed). The ssh, WireGuard and AmneziaWG
# ports are read from the settings files the install writes in
# /usr/local/etc/mvpn/; a port the host has no file for is not excluded.
#
# Per-account output is already reduced to one line per distinct
# (account, transport, remote-host, remote-port) tuple, and per-protocol
# output to one line per (account, protocol, direction), before ever
# leaving this node -- the local aggregator still does the actual
# ranking, this script only reduces raw packets into a deduplicated/
# summed observation set.
#
# Optional $1: capture-duration seconds (default 20).
#
# Emits, per distinct (account, transport, remote-host, remote-port)
# tuple actually observed this window:
#   <login_id>\t<transport>\t<remote_host>\t<remote_port>\t<bytes>
# transport: tcp | udp | other. bytes: payload bytes, both directions
#   collapsed onto the tuple -- feeds only "Most Hosts"/"Most Flows"
#   presence/distinctness, never a direction-split total.
# KNOWN GAP, not fixed here: the address/port split assumes tcpdump's
#   trailing ".<port>", which portless protocols (ICMP, ESP, ...) lack --
#   such a packet's own address is misread as host+port, fails the
#   id-map lookup, and is silently dropped rather than counted as
#   "other".
#
# Also emits, per (account, protocol, direction) observed on the tunnel
# interfaces this window -- tagged by which interface produced it before
# the four are merged for parsing, since a merged packet line otherwise
# carries no trace of its own interface:
#   CLIENT_TRAFFIC\t<login_id>\t<protocol>\t<rx|tx>\t<bytes>
# protocol: WireGuard | AmneziaWG | IKEv2. direction: rx when the
#   account's own tunnel address is the packet's source (arriving from
#   the peer), tx when it's the destination (heading to the peer) --
#   same sense as SwanActivityCapture.sh's own daemon rx/tx columns.
# Feeds "Most Traffic" and "By Protocol"'s CLIENT_IN group directly --
#   SwanActivityAggregate falls back to daemon-state cumulative rx/tx
#   only when this leg produced no CLIENT_TRAFFIC rows at all this probe.
#
# Also emits, from the `wan` leg, per (dimension, category, direction):
#   WAN_EXIT\t<TRANSPORT|FAMILY>\t<category>\t<rx|tx>\t<bytes>
# dimension: TRANSPORT (tcp|udp|other) or FAMILY (IPv4|IPv6) -- two
#   independent, overlapping breakdowns, not meant to sum together.
# Feeds "By Protocol"'s WAN-EXIT group directly -- SwanActivityAggregate
#   falls back to an honest tunnel-type derivation only when this leg
#   produced no rows at all (e.g. `wan` absent, or a genuinely empty
#   window).
set -eu
ACCOUNTS_DIR=/usr/local/etc/vpnmanager/accounts
IFACES=$(ifconfig -l)
CAPTURE_SECS="${1:-20}"

# --- this node's own `wan`-facing identity, needed only for the `wan`
# leg's own direction test and capture-filter exclusion below; empty
# when `wan` isn't present (case-gated at every use site) ---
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
      # Live shape: remote '"'"'<id>'"'"' @ <host>[<port>] [<vip4> <vip6> ...]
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
# Real WAN-exit leg, same bounded window, run alongside the tunnel-side
# captures above (not instead of).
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
# timeout(1) exits 124 on the expected $CAPTURE_SECS cutoff -- that's
# success here, not a failure; only surface captures that exited some
# other nonzero way.
for entry in $pids; do
  pid="${entry%%:*}"; tag="${entry#*:}"
  code=0
  wait "$pid" || code=$?
  if [ "$code" -ne 0 ] && [ "$code" -ne 124 ]; then
    echo "TRANSPORT_CAPTURE_FAIL:$tag:exit=$code:$(cat "$WORKDIR/$tag.err" 2>/dev/null | tr '\n' ' ')" >&2
  fi
done

# --- parse tunnel-interface packet headers, join against ip2id.tsv, sum bytes per tuple ---
# Explicitly the four tunnel-side files only (never wan.pkts, parsed
# separately below). Each file is tagged with its own tunnel protocol
# before merging -- a merged line otherwise carries no trace of which
# interface produced it.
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
    # tcpdump always appends ".<port>" as the final dot-delimited
    # segment for both IPv4 and IPv6, so splitting at the last "." is
    # safe for either family.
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
    # tcpdump -q reports TCP payload length as "tcp <N>"; UDP/ICMP/ESP
    # and most other IP payload types report "... length <N>" instead.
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

rm -rf "$WORKDIR"
