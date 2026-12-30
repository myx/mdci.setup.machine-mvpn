# setup.machine-mvpn

A whole mvpn server on one FreeBSD host. It requires `setup.feature-mvpn` for the VPN protocols and adds the rest: the host floor and its firewall with NAT, the RADIUS server, certbot, the vpnmanager application behind nginx, and the torrent detector, which reports and blocks nothing. The mesh is brought by `setup.feature-mvpn`.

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
| `MVPN_PORTAL_ADDRESSES` | the addresses or networks, separated by spaces, the portal reaches the manager from; nginx refuses every other | none |
| `MVPN_WAN_INTERFACE` | the uplink in the firewall | `wan` |
| `MVPN_OPENVPN_UDP_PORT`, `MVPN_OPENVPN_TCP_PORT` | the two OpenVPN instances, where `MVPN_OPENVPN` is `yes`; TCP may not be 80, 443 or the ssh port | none |
| `MVPN_POOL_IPV4_OPENVPN_UDP`, `MVPN_POOL_IPV6_OPENVPN_UDP`, `MVPN_POOL_IPV4_OPENVPN_TCP`, `MVPN_POOL_IPV6_OPENVPN_TCP` | the pools of the two instances, distinct, IPv4 /16 to /29 and IPv6 /64 to /95 | none |
| `MVPN_AMNEZIAWG_TRANSIT_POOLS` | pools that arrive from entry nodes over the mesh | may be empty |
| `MVPN_DIRECT_NETWORKS` | networks, separated by spaces, that a login with an exit node reaches from this server | may be empty |
| `MVPN_DETECTOR_SLACK_TOKEN`, `MVPN_DETECTOR_SLACK_CHANNEL` | where the detector reports | may be empty: it then reports nowhere unless both are set |

A missing one with no default stops its fragment with a message that names it.

The IPv6 pool of IKEv2, WireGuard or AmneziaWG, where that protocol is on, must be `/95` or wider, or the install stops: a narrower pool holds no login, and the application refuses a new login once a pool is used up. A `/80` pool holds 65535 logins.

The application has a switch for each backend. The fragment writes the four switches into the service environment from the protocol switches: IKEv2 turns IPsec on, and `MVPN_WIREGUARD`, `MVPN_AMNEZIAWG` and `MVPN_OPENVPN` turn their own backend on.

## One portal for many servers

One portal project states the portal once, and each server project requires it, as servers require the deploy client project of their namespace for its deploy key:

```
image-install:context-variable:MVPN_JWKS:import:.:keys/portal.jwks.json \
image-install:context-variable:MVPN_PORTAL_ADDRESSES:ensure:203.0.113.7 \
```

The keys file stands in the portal project. One project states `MVPN_JWKS`: a second statement replaces the first. Each `ensure` row adds one address.

## What a login may reach

A manager may set three settings on a login, each `true` or `false`, with `swan_create` or `swan_update`. One never said allows, and a change that does not say one keeps it.

| Setting | Disabled, the node refuses the login |
| --- | --- |
| `allow_lan` | the private networks, other than the other nodes of the mesh |
| `allow_internet` | every address outside the private networks, and it sends the login to no exit node |
| `allow_nodes` | the other nodes of the mesh and the clients behind them, and it sends the login to no exit node |

## Direct networks

What a login sends to a network of `MVPN_DIRECT_NETWORKS` never goes to its exit node: it leaves from this server. The WireGuard and AmneziaWG profiles keep these networks out of the tunnel, and the OpenVPN profile routes the IPv4 ones by the client's own gateway. An IKEv2 client is told nothing, so it sends them in, and they leave from this server. A profile issued before the list changed keeps what it said. A word of the list that is no address or CIDR network stops the install.

Without any setting, what such a login sends to the mesh network, or to the subnet of this server in the mesh, never goes to its exit node either.

## Who may lift a block

A login an administrator blocked is unblocked or deleted only by an administrator. A block a user set on their own login is theirs to lift. A blocked login whose account file does not say who blocked it counts as blocked by an administrator.

## Machine accounts

A machine account signs its own tokens with a key pair made on its own host. Its public key is one more key of `MVPN_JWKS`, with `"kid"` and `"mvpn_account"` both set to the account name. Its token is ES256 with that `kid`, and carries `username` equal to the account name, `is_admin` `false`, `role` `manager` and `exp`. The name is one no portal user holds. It reaches the manager only from an address of `MVPN_PORTAL_ADDRESSES`.

## What is here

- `host/install/` — eight fragments. Seven run before the host update, `machine-mvpn.4.restart.txt` after it.
- `data/mvpn-machine/` — the firewall script, the nginx front, and the detector rules and settings.
- `data/mvpn-raddb/` — the RADIUS server files.
- `data/mvpn-openvpn/` — the OpenVPN server configuration and its password check.
- `data/vpnmanager-app/` — the application.
- `data/os-commands/`, `data/os-services-rc.d/`, `data/sudoers.d/`, `data/cron.d/`, `data/monit/`, `data/ipfw.d/` — host files the FreeBSD floor and the monit feature place.
- `sh-scripts/MvpnTools.fn.sh`, `sh-lib/` — the operator tool: account activity, runtime status and DHT detection on the selected nodes, over ssh. `MvpnTools.fn.sh --help` says how.
- `sh-test/` — the checks. Each runs with `bash <file>`, needs no host, and reads `setup.feature-mvpn` beside this folder.

Depth is in `MAGIC.md`.
