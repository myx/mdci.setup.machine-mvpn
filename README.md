# setup.machine-mvpn

A whole mvpn server on one FreeBSD host. It requires `setup.feature-mvpn` for the VPN protocols and adds the rest: the host floor and its firewall with NAT, the RADIUS server, certbot, the vpnmanager application behind nginx, the mesh of servers, and the torrent detector.

The service, its folder and its commands are `vpnmanager`; the settings the application reads start with `MVPN_`. An existing `accounts/` folder and issued client devices carry over, and the data formats stay as they are.

## What the instance project gives

Besides the protocol switches and inputs of `setup.feature-mvpn`:

| Name | For | Default |
| --- | --- | --- |
| `MVPN_NAME` | the server name: certificate, nginx, what clients connect to | none |
| `MVPN_SSH_PORT` | sshd and its firewall rule | none |
| `MVPN_ACME_EMAIL` | the certbot account | none |
| `MVPN_RADIUS_SECRET` | the RADIUS server and strongSwan, one a host | none |
| `MVPN_JWKS` | the portal keys the application checks sign-in tokens with, as a JWKS JSON document | none |
| `MVPN_WAN_INTERFACE` | the uplink in the firewall | `wan` |
| `MVPN_MESH` | `yes` or `no`: join the mesh of servers | `no` |
| `MVPN_AMNEZIAWG_TRANSIT_POOLS` | pools that arrive from entry nodes over the mesh | may be empty |
| `MVPN_DETECTOR_SLACK_TOKEN`, `MVPN_DETECTOR_SLACK_CHANNEL` | where the detector reports | may be empty |

A missing one with no default stops its fragment with a message that names it.

The application has a switch for each backend. The fragment writes the four switches into the service environment from the protocol switches: IKEv2 or IKEv1 turns IPsec on, and `MVPN_WIREGUARD`, `MVPN_AMNEZIAWG` and `MVPN_OPENVPN` turn their own backend on.

## What is here

- `host/install/` — eight fragments. Seven run before the host update, `machine-mvpn.4.restart.txt` after it.
- `data/mvpn-machine/` — the firewall script, the nginx front, and the detector rules and settings.
- `data/mvpn-raddb/` — the RADIUS server files.
- `data/vpnmanager-app/` — the application.
- `data/os-commands/`, `data/os-services-rc.d/`, `data/sudoers.d/`, `data/cron.d/`, `data/monit/`, `data/ipfw.d/` — host files the FreeBSD floor and the monit feature place.
- `sh-scripts/RemoteSwanTools.fn.sh`, `sh-lib/` — the operator tooling.
- `sh-test/` — the checks. Each runs with `bash <file>`, needs no host, and reads `setup.feature-mvpn` beside this folder.

Depth is in `MAGIC.md`.
