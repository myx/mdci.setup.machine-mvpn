# MAGIC.md — setup.machine-mvpn

Maintainer notes. Users read `README.md`. How the packages compose: `../MAGIC.md`.

## The swan compatibility rule

- The host keeps what a swan server's data has: the RADIUS users file, the conf paths of both tunnels, `/usr/local/etc/vpnmanager` with `accounts/` and `data/`, and the account file fields. The host names are `vpnmanager` and `MVPN_`.
- Byte-identical to the output of the package it came from, for the same inputs: `swanctl.conf`, the five RADIUS files with the secret filled, and `suricata.yaml` for three pools. `nginx.conf` differs in its one socket line, `/tmp/vpnmanager.uvicorn.sock`. The firewall gives ipfw the same calls: 48 of the base, and the eight of the detector.
- What moved: the hook commands and the reload command are in `/usr/local/sbin`, where the floor places `data/os-commands`. The monit files are `monitrc-mvpn-mesh.conf` and `monitrc-mvpn-detector.conf`. A host moved from the old package keeps a `monitrc-swan.conf` and a `monitrc-suricata.conf` that name the same processes, and they are removed there by hand.

## The service user

- The application runs as `mvpn`, a user the application fragment makes with `myx.common lib/installUser`. It gets no ssh key.
- The package reads neither `MDCI_USER` nor `MDCI_PKEY` and defines no deploy user. Those stay the pair of the namespace deploy client.
- `mvpn` is in `freeradius`, to write the RADIUS users file, and in `wheel`, to read the charon socket. The sudo rule of the hook is for `wheel`, as it was.
- The service environment `.env` is written whole on every deploy, mode 640 with the group `mvpn`. It holds both server keys, read from the tunnel confs, and the path of the portal keys file.
- `.env` has one reader: `config.py`, with dotenv. So each value stands in single quotes, and the fragment stops on a value that holds a quote or a backslash.

## The firewall

- The machine keeps its own whole script, `data/mvpn-machine/ipfw.rules`, installed as `/usr/local/etc/ipfw.rules` and set as `firewall_script`. It does not use the standard script of `myx.common`.
- The reason: the standard script denies `10.0.0.0/8` arriving on `wan`, and IKE clients of a `10.` pool arrive there after decryption. This is a reading of the two scripts, not a host test.
- The script reads `/usr/local/etc/mvpn/machine.conf`, sources every `ipfw.d/ipfw-mvpn-*.sh`, and adds a NAT row only for a pool whose protocol left its settings file.
- The firewall is loaded again by the detector fragment only, and only where no detector rule is loaded yet. A changed rule reaches a running host at its next firewall restart.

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
- It wrote the monit check of tincd on every host. Monit starts what it checks, so a server outside the mesh got tincd started. Here the check is written only where `MVPN_MESH` is `yes`.
- The detector daemon file is the old text unchanged, and still makes its named pipe under `/tmp`.
- The promtail part of the detector is left out: it works only on a host with a promtail config.

## Not done

- Nothing here ran on a host.
- The operator tooling under `sh-lib` and `sh-scripts/RemoteSwanTools.fn.sh` is the old text with its folder paths renamed. It parses, and has no check.

## Scope

- Everything a whole mvpn server needs beyond the protocols of `setup.feature-mvpn`: the host floor, its own firewall script with NAT, the RADIUS server, certbot with the reload command, the vpnmanager application behind nginx, the mesh of servers, the torrent detector, and the restart.
- It provides `standard/setup.machine-mvpn`, and rests on `standard/setup.feature-tincd` for the mesh network `swanmesh`.
- The feature runs first. A fragment of the machine reads inputs the feature already refused when unset, and a check of the machine holds that for every name.
