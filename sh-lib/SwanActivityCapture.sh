#!/usr/bin/env bash
# ssh-piped into one swan node -- by keeper-ndm.swan-activity-watch.routine
# (daemon-state leg) and by SwanActivityCombinedCapture.sh. Not deployed,
# not auto-run; needs a fresh human-owner go-ahead each invocation.
#
# Reads only already-established WireGuard/AmneziaWG/strongSwan daemon
# state (wg/awg dump, swanctl --list-sas) -- no packet capture. Resolves
# each peer/SA to a real account by exact WG/AWG pubkey match or IKEv2
# EAP identity against /usr/local/etc/vpnmanager/accounts/*.account.json,
# never by tunnel IP alone (see ncz/infra/accounts-ncz/MAGIC.md). Only a
# peer/SA genuinely seen connected/exchanging this snapshot is emitted --
# never a configured-peer roster, never cumulative-since-ever.
#
# rx_bytes/tx_bytes below are the daemon's own cumulative-since-start
# counters, read as-is, never diffed -- SwanActivityAggregate's own
# fallback source only when SwanActivityTransportCapture.sh produced no
# real per-window data for that account/protocol this probe.
#
# Emits one TSV line per (session, protocol, family) peer/SA observed:
#   <swan_id>\t<protocol>\t<family>\t<exit_node>\t<remote_host>\t<rx_bytes>\t<tx_bytes>
# exit_node: this account's own account.json "exit-node" (may legitimately
#   differ from the node this ran on -- this node is this row's *entry*
#   node; entry_node itself is tagged by the caller when merging).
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

# --- account identity maps: pubkey -> swan_id (wg, awg), swan_id -> exit_node ---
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
# EAP identity is normally the swan_id verbatim, but some client configs
# (native/PSK/cert-only) fall back to their own address as the IKE
# identity -- validate $id against the known account-id set (exit.tsv)
# and drop the row entirely rather than leak a raw IP as an "id".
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
