#!/usr/bin/env bash
# Operational diagnostic script, not part of the deployed swan image (no
# project.inf reference) -- piped into one node's shell over ssh by
# `SwanTorrentDetect.include`. Not scheduled or auto-run; every live
# invocation needs its own fresh human-owner go-ahead.
#
# Renamed from the retired `watch-torrent-detect.sh` (never edited
# directly, per the human-owner's own standing "watch-*.sh is read-only
# reference, new capture logic goes in a brand-new non-watch-named
# file" rule) -- DHT capture/hex-parse logic carried over unchanged.
#
# REAL FIX added in this rename: the retired script emitted the bare
# tunnel IP as its own identity column, deferring account-id resolution
# entirely to a separate, multi-call sweep
# (`keeper-ndm.swan-torrent-watch.routine`'s own **resolve-identity**
# step). Live-verified against a real node this pass, `--torrent-detect
# -report`'s own report showed a raw tunnel IP (`10.34.0.3`) instead of
# an account name -- the human-owner's own repeatedly-emphasized rule is
# that report output must always show the resolved account name, never
# a bare tunnel IP or credential. This script now builds the exact same
# pubkey/EAP-identity join map `SwanActivityTransportCapture.sh` already
# builds and trusts (WireGuard/AmneziaWG: peer's own AllowedIPs from
# `wg`/`awg show <iface> dump`, joined to swan_id by exact public-key
# match; IKEv2: `swanctl --list-sas`'s own virtual-IP list, joined by
# validated EAP identity) and resolves every DHT_CONFIRMED/HASH tunnel
# IP through it before ever emitting a row -- an IP that doesn't resolve
# to a known account (e.g. tinc-mesh backbone traffic, or a session that
# ended between capture and identity read) is dropped, never reported
# as a bare IP or guessed at. Same "never by tunnel IP alone" rule as
# `ncz/infra/accounts-ncz/MAGIC.md`.
#
# Successor to (half of) the retired `torrent-watch-remote-sweep.sh` --
# UDP DHT capture/detection only. The flow/peer-count table that script
# also produced from plain (non -xx) tcpdump captures on the same
# interfaces has been split out entirely; it was dead code (nothing ever
# consumed that peer-count table in any report) and is not reproduced
# here. Traffic-volume/session flow reporting is a separate, unrelated
# capability now (`watch-flow-capture.sh` and its own
# `keeper-ndm.swan-flow-watch.routine`) -- not part of BitTorrent
# detection specifically, and this script has no dependency on it.
#
# Runs entirely on the swan node via ssh. Captures every present VPN
# interface for 50s in parallel (one `tcpdump -xx udp` hex capture per
# interface), merges server-side, and extracts DHT KRPC bencode markers
# (find_node/get_peers/announce_peer) from the raw hex, plus any
# accompanying info_hash -- DHT itself is not encrypted, so this is a
# reliable positive signal independent of who hosts the destination IP.
# No plain (non -xx) capture and no <account_ip>/<peer_ip> pair
# extraction happens here at all -- that was the dead peer-count code.
# Read-only, non-destructive, headers/addresses and DHT bencode marker
# strings only -- no other payload content is read or logged.
#
# Optional $1: capture-duration seconds for the per-interface tcpdump
# window (default 50, unchanged from this script's original hardcoded
# value) -- `keeper-ndm.swan-torrent-watch.routine`'s own **round-sweep**
# step still pipes this script in with no arguments at all
# (`bash -s < SwanTorrentDetectCapture.sh`), so that default is
# load-bearing and must never change out from under it;
# `RemoteSwanTools.fn.sh`'s own `--torrent-detect[-report]` subcommands
# are what pass this argument explicitly, via their own `--probe-time`
# flag.
#
# Emits, one per line: `<swan_id>\tDHT_CONFIRMED\t<tunnel_ip>\t<node>\t<method>`
# / `<swan_id>\tHASH:<hex>\t<tunnel_ip>\t<node>\t<method>` -- resolved
# account id first (never a bare tunnel IP alone), raw tunnel_ip/node/
# resolution-method riding along for callers that need the detail behind it.
set -eu
ACCOUNTS_DIR=/usr/local/etc/vpnmanager/accounts
IFACES=$(ifconfig -l)
WORKDIR=$(mktemp -d)
trap 'rm -rf "$WORKDIR"' EXIT
CAPTURE_SECS="${1:-50}"
NODE="$(hostname)"

# --- account identity maps: pubkey -> swan_id (wg, awg), known swan_ids ---
# Same account.json read `SwanActivityTransportCapture.sh` already
# does -- duplicated here rather than shared, since these are
# independent ssh-piped scripts with no shared include of their own
# (matching this family's existing one-file-per-ssh-payload convention).
command -v perl >/dev/null 2>&1 || { echo "CAPTURE_FAIL:no-perl" >&2; exit 1; }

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

# --- tunnel-ip -> swan_id/method map, the join key the DHT parse below uses ---
: > "$WORKDIR/ip2id.tsv"

if command -v wg >/dev/null 2>&1; then
  case " $IFACES " in
    *" wg0 "*)
      wg show wg0 dump 2>/dev/null | tail -n +2 | while IFS=$'\t' read -r pubkey _psk _endpoint allowed _hs _rx _tx _keepalive; do
        id=$(awk -F'\t' -v pk="$pubkey" '$1==pk{print $2; exit}' "$WORKDIR/wg.pub.tsv")
        [ -z "$id" ] && continue
        ip="${allowed%%/*}"
        ip="${ip%%,*}"
        [ -n "$ip" ] && printf '%s\t%s\tWG key match\n' "$ip" "$id" >> "$WORKDIR/ip2id.tsv"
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
        [ -n "$ip" ] && printf '%s\t%s\tAWG key match\n' "$ip" "$id" >> "$WORKDIR/ip2id.tsv"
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
        for my $vip (split(/\s+/, $vips)) {
          (my $bare = $vip) =~ s{/.*$}{};
          print "$bare\t$id\tIKEv2 EAP identity\n" if length $bare;
        }
      }
    }
  ' "$WORKDIR/known.tsv" >> "$WORKDIR/ip2id.tsv"
fi

# Parser piped directly onto each interface's own tcpdump instead of
# run once over a `cat`-merged dump after every capture finishes --
# `-l` line-buffers tcpdump so perl consumes packets as they're
# captured, overlapping most of the parse with the still-running
# probeTime window instead of adding it as a tail afterward (live-
# measured this pass: the post-capture parse alone added up to ~15-30s
# on a busy node). Each interface gets its own perl (state below is
# already scoped per-packet, so per-interface instances are equivalent
# to the one shared-stream instance this replaces).
PARSE_PERL='
    my $mapFile = shift @ARGV;
    my $node = shift @ARGV;
    my (%id, %method);
    if (open(my $mf, "<", $mapFile)) {
      while (<$mf>) { chomp; my ($ip, $swanid, $m) = split /\t/; $id{$ip} = $swanid if defined $swanid; $method{$ip} = $m if defined $m; }
      close $mf;
    }
    my ($cur_ip, $hex) = ("", "");
    sub flush {
      # Always clear per-packet hex here first -- an early return below
      # (unresolved cur_ip, e.g. tinc-mesh backbone traffic) must never
      # leave this packet bytes bleeding into the next packet.
      my $bytes = $hex; $hex = "";
      return unless $cur_ip && $bytes;
      return unless exists $id{$cur_ip}; # unresolved -- never guessed/reported by bare IP
      my $swanid = $id{$cur_ip};
      my $m = $method{$cur_ip} // "";
      my $bin = pack("H*", $bytes);
      print "$swanid\tDHT_CONFIRMED\t$cur_ip\t$node\t$m\n" if $bin =~ /find_node|get_peers|announce_peer/;
      if ($bin =~ /9:info_hash20:(.{20})/s) { print "$swanid\tHASH:" . unpack("H*", $1) . "\t$cur_ip\t$node\t$m\n"; }
    }
    while (<STDIN>) {
      if (/^\d\d:\d\d:\d\d\.\d+ IP /) {
        flush(); $cur_ip = "";
        if (/IP (10\.\d+\.\d+\.\d+)/) { $cur_ip = $1; }
        elsif (/> (10\.\d+\.\d+\.\d+)/) { $cur_ip = $1; }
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
        # `|| true` before the marker-echo: under `set -e`, a nonzero
        # pipeline status (perl's, since no `pipefail`) would otherwise
        # abort this subshell right here, before PIPESTATUS is ever
        # written out -- same "cmd ; rc=$? never reached" hazard as a
        # bare `wait`, one statement earlier.
        ( timeout "$CAPTURE_SECS" tcpdump -xx -n -l -i "$ifc" udp 2>"$WORKDIR/$ifc.dht.err" \
            | perl -e "$PARSE_PERL" "$WORKDIR/ip2id.tsv" "$NODE" > "$WORKDIR/$ifc.dht.parsed" || true
          echo "${PIPESTATUS[0]}" > "$WORKDIR/$ifc.dht.captureExit" ) &
        pids="$pids $!:$ifc.dht"
        ;;
    esac
  done
fi
# timeout(1) exits 124 on the expected $CAPTURE_SECS cutoff -- that's
# success here, not a failure; only surface captures that exited some
# other nonzero way. Exit code read back from the leg's own marker file,
# not `wait`'s own status -- backgrounding a `cmd1 | cmd2` pipeline makes
# `$!`/`wait` report cmd2's (perl's) status, not tcpdump's.
for entry in $pids; do
  pid="${entry%%:*}"; tag="${entry#*:}"
  wait "$pid" 2>/dev/null || true
  code="$(cat "$WORKDIR/$tag.captureExit" 2>/dev/null || echo 1)"
  if [ "$code" -ne 0 ] && [ "$code" -ne 124 ]; then
    echo "CAPTURE_FAIL:$tag:exit=$code:$(cat "$WORKDIR/$tag.err" 2>/dev/null | tr '\n' ' ')" >&2
  fi
done

cat "$WORKDIR"/*.dht.parsed 2>/dev/null | sort -u

rm -rf "$WORKDIR"
