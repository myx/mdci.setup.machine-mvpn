import os
from ipaddress import ip_network

PREFIX = "SWANMANAGER"

CREDENTIALS_EXPORT_PATH = os.environ.get(f"{PREFIX}_CREDENTIALS_EXPORT_PATH", "/usr/local/etc/raddb/users")
ACCOUNTS_STORAGE_PATH = os.environ.get(f"{PREFIX}_ACCOUNTS_STORAGE_PATH", '/usr/local/etc/swanmanager/accounts')

# TODO: Throw error if not configured explicitly
JWT_SECRET = os.environ.get(f"{PREFIX}_JWT_SECRET", "notasecret")
JWT_ALGO = os.environ.get(f"{PREFIX}_JWT_ALGO", "HS256")

# TODO: Throw error if not configured explicitly
ipv6_pool = os.environ.get(f"{PREFIX}_SWAN_VPN_POOL_IPV6", '2a01:4f8:fff0:7b:1100::')
if '/' not in ipv6_pool:
    ipv6_pool = f'{ipv6_pool}/80'

SWAN_VPN_POOL_IPV6 = ip_network(ipv6_pool)

ipv4_pool = os.environ.get(f"{PREFIX}_SWAN_VPN_POOL_IPV4", '10.3.0.0')
if '/' not in ipv4_pool:
    ipv4_pool = f'{ipv4_pool}/16'

SWAN_VPN_POOL_IPV4 = ip_network(ipv4_pool)


# WireGuard
WG_CONFIG_PATH = os.environ.get(f"{PREFIX}_WG_CONFIG_PATH", '/usr/local/etc/wireguard/wg0.conf')
WG_SERVER_PRIVATE = os.environ.get(f"{PREFIX}_WG_SERVER_PRIVATE", "")
WG_SERVER_HOST = os.environ.get(f"{PREFIX}_WG_SERVER_HOST", 'swan-devel.ndm9.xyz')
WG_SERVER_PORT = os.environ.get(f"{PREFIX}_WG_SERVER_PORT", '40127')
WG_HANDSHAKE_TIME = os.environ.get(f"{PREFIX}_WG_HANDSHAKE_TIME", 3)

ipv6_pool = os.environ.get(f"{PREFIX}_WG_VPN_POOL_IPV6", '2a01:4f8:fff0:7b:1101::')
if '/' not in ipv6_pool:
    ipv6_pool = f'{ipv6_pool}/80'

WG_VPN_POOL_IPV6 = ip_network(ipv6_pool)

ipv4_pool = os.environ.get(f"{PREFIX}_WG_VPN_POOL_IPV4", '10.5.0.0')
if '/' not in ipv4_pool:
    ipv4_pool = f'{ipv4_pool}/16'

WG_VPN_POOL_IPV4 = ip_network(ipv4_pool)

SWAN_CLUSTER_CONFIG_PATH = os.environ.get(f"{PREFIX}_SWAN_CLUSTER_CONFIG_PATH", "/usr/local/etc/swanmanager/swan-cluster.conf")

# OS related data folder path
OS_RELATED_DIR_PATH = os.environ.get(f"{PREFIX}_OS_RELATED_DIR_PATH", "/usr/local/etc/swanmanager/data")
OS_CONFIGS_HOOK_COMMAND = os.environ.get(f"{PREFIX}_OS_CONFIGS_HOOK_COMMAND", "uname")

# AmneziaWG
AWG_ENABLED = os.environ.get(f"{PREFIX}_AWG_ENABLED", "false").lower() == "true"
AWG_CONFIG_PATH = os.environ.get(f"{PREFIX}_AWG_CONFIG_PATH", '/usr/local/etc/amnezia/awg0.conf')
AWG_SERVER_PRIVATE = os.environ.get(f"{PREFIX}_AWG_SERVER_PRIVATE", "")
AWG_SERVER_HOST = os.environ.get(f"{PREFIX}_AWG_SERVER_HOST", "")
AWG_SERVER_PORT = os.environ.get(f"{PREFIX}_AWG_SERVER_PORT", '40128')
AWG_HANDSHAKE_TIME = int(os.environ.get(f"{PREFIX}_AWG_HANDSHAKE_TIME", 3))

ipv4_pool = os.environ.get(f"{PREFIX}_AWG_VPN_POOL_IPV4", '10.28.0.0')
if '/' not in ipv4_pool:
    ipv4_pool = f'{ipv4_pool}/16'
AWG_VPN_POOL_IPV4 = ip_network(ipv4_pool)

ipv6_pool = os.environ.get(f"{PREFIX}_AWG_VPN_POOL_IPV6", '2a01:230:4:bf2:1102::')
if '/' not in ipv6_pool:
    ipv6_pool = f'{ipv6_pool}/80'
AWG_VPN_POOL_IPV6 = ip_network(ipv6_pool)

AWG_JC = int(os.environ.get(f"{PREFIX}_AWG_JC", 7))
AWG_JMIN = int(os.environ.get(f"{PREFIX}_AWG_JMIN", 50))
AWG_JMAX = int(os.environ.get(f"{PREFIX}_AWG_JMAX", 1000))
AWG_S1 = int(os.environ.get(f"{PREFIX}_AWG_S1", 86))
AWG_S2 = int(os.environ.get(f"{PREFIX}_AWG_S2", 574))
AWG_H1 = int(os.environ.get(f"{PREFIX}_AWG_H1", 1234567890))
AWG_H2 = int(os.environ.get(f"{PREFIX}_AWG_H2", 1357924680))
AWG_H3 = int(os.environ.get(f"{PREFIX}_AWG_H3", 2468013579))
AWG_H4 = int(os.environ.get(f"{PREFIX}_AWG_H4", 987654321))

# The protocols this server offers, named to a client at sign-in: words separated by spaces, none where unset
PROTOCOLS = os.environ.get(f"{PREFIX}_PROTOCOLS", "").split()
