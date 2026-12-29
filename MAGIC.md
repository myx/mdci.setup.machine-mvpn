# MAGIC.md — setup.machine-mvpn

Maintainer notes. Users read `README.md`. How the packages compose: `../MAGIC.md`.

## The swan compatibility rule

- The host keeps what a swan server's data has: the RADIUS users file, the conf paths of both tunnels, `/usr/local/etc/vpnmanager` with `accounts/` and `data/`, and the account file fields. The host names are `vpnmanager` and `MVPN_`.
- Byte-identical to the output of the package it came from, for the same inputs: `swanctl.conf`, the five RADIUS files with the secret filled, and `suricata.yaml` for three pools. `nginx.conf` differs in its socket line, `/tmp/vpnmanager.uvicorn.sock`, and its access rule: nginx admits `MVPN_PORTAL_ADDRESSES` alone, on the whole server. The firewall gives ipfw the same calls: 48 of the base, the eight of the detector, the three of the direct networks, and the four of the mesh table.
- What moved: the hook commands and the reload command are in `/usr/local/sbin`, where the floor places `data/os-commands`. The monit file of the detector is `monitrc-mvpn-detector.conf`. A host moved from the old package keeps a `monitrc-swan.conf` and a `monitrc-suricata.conf` that name the same processes, and they are removed there by hand.
- The mesh is brought by `setup.feature-mvpn`. A host that was given the network `swanmesh` by this package keeps its `tincd_cfg` entry and its `monitrc-mvpn-mesh.conf`, which are removed there by hand.

## The service user

- The application runs as `mvpn`, made once with `pw useradd`, with home `/var/empty`. A user that stands is not touched: `myx.common lib/installUser` makes root write under the user's home on every run. It gets no ssh key.
- The package reads neither `MDCI_USER` nor `MDCI_PKEY` and defines no deploy user. Those stay the pair of the namespace deploy client.
- `mvpn` is in neither `wheel` nor `freeradius`. The charon socket loads connections whose scripts run as root, and FreeRADIUS runs commands that a users file names.
- Root never reads, writes, chowns or executes anything inside a folder `mvpn` can write. `/usr/local/etc/vpnmanager` belongs to root; `mvpn` owns only `accounts/` and `data/` in it, and writes the other files there in place. The application and its venv belong to root.
- `rc` is given no user: `daemon` stays root, owns the pid file and runs the application as `mvpn` with `-u`.
- `sudo` gives `mvpn` three commands: `mvpn-hook-root` (exit rules on stdin), `mvpn-awg-peer` (one peer of `awg0`, inside its pool) and `mvpn-swan` (list and terminate, named by `MVPN_SWAN_COMMAND`).
- A tunnel conf holding a `PreUp`, `PostUp`, `PreDown` or `PostDown` line stops the deploy and the hook. A peer of the manager has one address, inside the conf's own `Address` pool.
- The service environment `.env` is written whole on every deploy, mode 640 with the group `mvpn`. It holds both server keys, read from the tunnel confs, and the path of the portal keys file.
- `.env` has one reader: `config.py`, with dotenv. So each value stands in single quotes, and the fragment stops on a value that holds a quote or a backslash.

## The firewall

- The machine keeps its own whole script, `data/mvpn-machine/ipfw.rules`, installed as `/usr/local/etc/ipfw.rules` and set as `firewall_script`. It does not use the standard script of `myx.common`.
- The standard script denies `10.0.0.0/8` arriving on `wan`, where IKE clients of a `10.` pool arrive after decryption. The IKE rule file of the feature jumps that deny. The script of the machine has no such deny. This is a reading of the scripts, not a host test.
- The script reads `/usr/local/etc/mvpn/machine.conf`, sources every `ipfw.d/ipfw-mvpn-*.sh`, and adds a NAT row only for a pool whose protocol left its settings file.
- The firewall is loaded again by the detector fragment, where no detector rule is loaded yet, and by the restart, where OpenVPN is on and rule 509 is missing. The restart also reloads the firewall where rule 349 or the table `mvpnMesh` is missing. Any other changed rule reaches a running host at its next firewall restart.
- Per-login limits: the manager writes `limit-rules.txt`, the hook loads it into `ipfw` tables by swap and keeps a copy for boot. Rules 120 to 123 enforce it. Router nodes have no such rules.
- An administrator's block is recorded in `blocked-by-admin`. A user who is not an administrator cannot lift it or delete that login.
- Direct networks: the manager puts `MVPN_DIRECT_NETWORKS` into `limit-rules.txt` as table `mvpnDirect`. The two rules 349 skip the forwards of 350 and 360 for them, and leave the count rule 348 in the path.
- The mesh: `mvpn-mesh-table` fills the table `mvpnMesh` from the applied mesh lists, with each mesh network and the own subnet of the node there, and two more rules 349 skip the forwards for them. The firewall runs it at its start, and `mvpn-mesh apply` after each list.
- The `login` command of the manager CLI makes or resets a login and reads no portal key. `domain/authorization_errors.py` keeps the store apart from the token check, which does.

## What the application needs

- Each backend has its own switch in the service environment, `MVPN_IPSEC_ENABLED`, `MVPN_WG_ENABLED`, `MVPN_AWG_ENABLED` and `MVPN_OPENVPN_ENABLED`, each `true` or `false` with no default. The fragment sets them from the protocol switches of the instance project. A backend that is off is not read, written or called, and a request for it answers `bad_request`.
- The sign-in answer carries the four protocol flags from those switches.
- The portal keys come from the JWKS file the instance gives in `MVPN_JWKS`, written to `/usr/local/etc/vpnmanager/jwks.json` and named by `MVPN_JWKS_PATH`. The code holds no key and accepts no shared secret. `MVPN_JWT_SECRET` is gone.
- `config.py` loads the service environment with dotenv and is the one reader of the settings for the service and the commands. It holds no default pool, host or address of another tenant; a needed setting that is missing stops the start with its name.
- `api.py` does no work at import. The startup event rebuilds the RADIUS users file, the tunnel confs and the OS files, and the accepted origins come from `MVPN_CORS_ORIGINS`, set to `*`.
- Every change of an account runs under one lock across processes, the file named by `MVPN_LOCK_FILE_PATH`.
- The RADIUS module file `mods-enabled/swanmanager` names no program and nothing calls it. It is kept byte for byte.

## Found in the package it came from

- Its `swanmanager-upgrade` was written from an unquoted heredoc, so `$APP_SRC` was empty in the installed command. It stopped at its own test on every run, and its rsync line named `/` as the source. Here the command is a plain file and keeps the variable.
- Its detector daemon made its named pipe under `/tmp`, named a Slack channel of its own and passed the token on the command line of curl. Here the pipe is under `/var/run`, the daemon reports only where a token and a channel are set, and curl reads the token on its input. It detects and blocks nothing.
- The promtail part of the detector is left out: it works only on a host with a promtail config.

## Not done

- Nothing here ran on a host.
- The operator tooling under `sh-lib` and `sh-scripts/RemoteSwanTools.fn.sh` carries the names of this service. Its check covers its text and a call with no target; no probe ran on a host.

## Scope

- Everything a whole mvpn server needs beyond the protocols and the mesh of `setup.feature-mvpn`: the host floor, its own firewall script with NAT, the RADIUS server, certbot with the reload command, the vpnmanager application behind nginx, the torrent detector, and the restart.
- It provides `standard/setup.machine-mvpn` and holds no tinc step of its own.
- The feature runs first. A fragment of the machine reads inputs the feature already refused when unset, and a check of the machine holds that for every name.

## OpenVPN

- `machine-mvpn.1.openvpn.txt` installs where `MVPN_OPENVPN` is `yes`. It makes the CA, the server certificate and the `tls-crypt` key on the host under `/usr/local/etc/openvpn/pki`. The CA is never made again, because issued profiles carry it.
- Switched off on a host that served it, the fragment disables and stops both instances and removes their monit file, firewall settings and rules, and the RADIUS secret. With IPsec off too it empties the RADIUS users file. The PKI stays.
- `data/mvpn-openvpn/server.conf` serves both instances: `server.conf` (UDP) and `openvpn_tcp.conf` (TCP, run by the port's rc script under the name `openvpn_tcp`). Each has its own pools, client folder and management socket.
- Both instances drop to the `openvpn` user. It owns `run/` and the client folders, and its group reads the password check and the RADIUS secret.
- A client signs in with login and secret. `auth-radius` asks the RADIUS server of the host. A login with no client file is refused (`ccd-exclusive`).
- The manager writes one client file an account in each instance, with the address `pool + offset + 1`. Block writes `disable`; block and delete end the session through the management socket.
- The service group reads the CA certificate and the `tls-crypt` key and writes the client folders. It gets no private key.
- One profile serves every account. It holds the CA certificate and the shared `tls-crypt` key, and no private key or secret.
- The manager gathers no OpenVPN online state, traffic or last login. The portal's `ovpn_` statistics stay empty.

## The tunnel confs

- `wg-quick` runs the `PostUp` lines of a conf as root, so `wg0.conf` and `awg0.conf` stay with root alone. `mvpn` never writes them.
- The manager writes its peers to `/usr/local/etc/vpnmanager/wg0.peers` and `awg0.peers`. `mvpn-hook-root` runs `mvpn-tunnel-conf`, which writes the conf from its own interface lines, the checked peers and the `mvpn-mesh` blocks, then syncs the running interface.
- A peers file holds `#<login name>` comments, `[Interface]` and `[Peer]` headers, `PublicKey` and one IPv4 `/32` `AllowedIPs`, each as it stands or disabled by `#! `. Any other line, or a link, fails the hook and leaves the conf.
- The RADIUS users file goes the same way: the manager writes `radius.users`, and `mvpn-radius-users` checks each line and writes `raddb/users`.
- A request takes a `user_id` of letters, digits, `._@-`, 64 at most. A stored login name outside those characters is left out of every file at the start.
- A login is created or changed only for a token `username` of the same characters, not starting with `._@-`, 237 at most: it names the account file.
- A new login takes an offset inside every enabled IPv4 and IPv6 pool, short of the server address of a tunnel and the broadcast address. A full pool refuses it.
- An IPv6 address is `(offset << 32) + 1` into its pool. So a `/80` pool holds 65535 offsets, a `/95` pool one, and a narrower pool none: it refuses every new login.
- A login with no password, or one the users file cannot hold, is written rejected. A create, change, block, unblock or delete applies every backend and the hook, then reports what failed. The same change sent again is applied whole, every backend and the hook. An unblock writes the saved secret to RADIUS before it lifts the reject. A delete keeps the login, blocked, until every backend and the hook took the removal, so it can be sent again.
