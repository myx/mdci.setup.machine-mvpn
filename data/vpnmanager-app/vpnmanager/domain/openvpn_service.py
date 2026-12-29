"""The OpenVPN backend: one client file an account in each instance, the end of a live session, the client profile."""

import os
import re
import socket
from logging import getLogger

import vpnmanager.config
from vpnmanager.util.atomic import AtomicOpen

logger = getLogger()

MANAGED_MARKER = "# managed by vpnmanager\n"
# a login id is a file name, a RADIUS user name, the common name of its session and a word of a management command
LOGIN_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")


def instances():
    """The client folder, the pools and the management socket of the UDP and of the TCP instance."""
    return (
        (vpnmanager.config.OVPN_UDP_CCD_PATH, vpnmanager.config.OVPN_UDP_VPN_POOL_IPV4,
         vpnmanager.config.OVPN_UDP_VPN_POOL_IPV6, vpnmanager.config.OVPN_UDP_MANAGEMENT_PATH),
        (vpnmanager.config.OVPN_TCP_CCD_PATH, vpnmanager.config.OVPN_TCP_VPN_POOL_IPV4,
         vpnmanager.config.OVPN_TCP_VPN_POOL_IPV6, vpnmanager.config.OVPN_TCP_MANAGEMENT_PATH),
    )


def login_addresses(offset):
    """The address pair of an account in each instance, after the address of the server. None where a pool is too small."""
    addresses = []
    for _, pool_ipv4, pool_ipv6, _ in instances():
        if offset + 1 >= min(pool_ipv4.num_addresses, pool_ipv6.num_addresses) - 1:
            return []
        addresses.append((pool_ipv4.network_address + offset + 1, pool_ipv6.network_address + offset + 1))
    return addresses


def check_login(login_id, offset):
    if not LOGIN_ID_PATTERN.fullmatch(login_id):
        raise ValueError(f"Login name {login_id!r} cannot be served by OpenVPN")
    if not login_addresses(offset):
        raise ValueError("The OpenVPN pools are full")


def set_client(login_id, offset, blocked):
    addresses = login_addresses(offset)
    if not addresses or not LOGIN_ID_PATTERN.fullmatch(login_id):
        logger.warning("No OpenVPN client file for %r", login_id)
        return
    for (folder, pool_ipv4, pool_ipv6, _), (ipv4, ipv6) in zip(instances(), addresses):
        with AtomicOpen(os.path.join(folder, login_id), "w") as file:
            # the server dropped root and reads the file as another user, whatever the umask of the service
            os.fchmod(file.fileno(), 0o644)
            file.write(f"{MANAGED_MARKER}ifconfig-push {ipv4} {pool_ipv4.netmask}\n"
                       f"ifconfig-ipv6-push {ipv6}/{pool_ipv6.prefixlen}\n"
                       + ("disable\n" if blocked else ""))


def delete_client(login_id):
    if not LOGIN_ID_PATTERN.fullmatch(login_id):
        return
    for folder, _, _, _ in instances():
        try:
            os.remove(os.path.join(folder, login_id))
        except FileNotFoundError:
            pass


def prune_clients(login_ids):
    """Removes the client files of logins that are gone. A file made by hand stays."""
    for folder, _, _, _ in instances():
        for entry in os.scandir(folder):
            if entry.name in login_ids or not entry.is_file():
                continue
            with open(entry.path) as file:
                managed = file.readline() == MANAGED_MARKER
            if managed:
                os.remove(entry.path)


def disconnect(login_id):
    """Ends the live session of a login on both instances. An instance that does not answer is logged."""
    if not LOGIN_ID_PATTERN.fullmatch(login_id):
        return
    for _, _, _, socket_path in instances():
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(5)
                connection.connect(socket_path)
                with connection.makefile("rw") as stream:
                    stream.readline()
                    stream.write(f"kill {login_id}\n")
                    stream.flush()
                    stream.readline()
                    stream.write("quit\n")
        except OSError as error:
            logger.warning("OpenVPN session of %s not ended at %s: %s", login_id, socket_path, error)


def client_profile():
    """The profile of this server, one for every account: the login and its secret are typed in the client."""
    with open(vpnmanager.config.OVPN_CA_PATH) as file:
        authority = file.read()
    with open(vpnmanager.config.OVPN_TLS_CRYPT_PATH) as file:
        tls_crypt = file.read()
    host = vpnmanager.config.OVPN_SERVER_HOST
    # the direct networks keep the client's own gateway
    direct_routes = "".join(f"route {direct_net.network_address} {direct_net.netmask} net_gateway\n" for direct_net in vpnmanager.config.DIRECT_NETWORKS if direct_net.version == 4)
    return ("client\n"
            "dev tun\n"
            f"remote {host} {vpnmanager.config.OVPN_UDP_PORT} udp\n"
            f"remote {host} {vpnmanager.config.OVPN_TCP_PORT} tcp\n"
            "connect-retry 3 10\n"
            "resolv-retry infinite\n"
            "nobind\n"
            "persist-key\n"
            "persist-tun\n"
            "remote-cert-tls server\n"
            "auth-user-pass\n"
            "verb 3\n"
            f"{direct_routes}"
            f"<ca>\n{authority}</ca>\n"
            f"<tls-crypt>\n{tls_crypt}</tls-crypt>\n")
