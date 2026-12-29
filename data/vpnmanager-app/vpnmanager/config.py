import os
from ipaddress import ip_network

import dotenv

dotenv.load_dotenv("/usr/local/etc/vpnmanager/.env")

PREFIX = "MVPN"


def backendSwitch(switchName):
    """One backend switch: true or false, and nothing else, with no default."""
    switchValue = os.environ.get(switchName)
    if switchValue not in ("true", "false"):
        raise SystemExit(f"ERROR: {switchName} is not set to true or false")
    return switchValue == "true"


def requiredSetting(settingName):
    """One setting the service needs, with no default: a missing one stops the start."""
    settingValue = os.environ.get(settingName)
    if not settingValue:
        raise SystemExit(f"ERROR: {settingName} is not set")
    return settingValue


def poolNetwork(settingName, prefixLength):
    """One VPN pool as a network: a pool with no prefix takes the prefix of its family."""
    poolText = requiredSetting(settingName)
    if "/" not in poolText:
        poolText = f"{poolText}/{prefixLength}"
    return ip_network(poolText)


IPSEC_ENABLED = backendSwitch(f"{PREFIX}_IPSEC_ENABLED")
WG_ENABLED = backendSwitch(f"{PREFIX}_WG_ENABLED")
AWG_ENABLED = backendSwitch(f"{PREFIX}_AWG_ENABLED")
OVPN_ENABLED = backendSwitch(f"{PREFIX}_OPENVPN_ENABLED")

ACCOUNTS_STORAGE_PATH = requiredSetting(f"{PREFIX}_ACCOUNTS_STORAGE_PATH")
LOCK_FILE_PATH = requiredSetting(f"{PREFIX}_LOCK_FILE_PATH")
JWKS_PATH = requiredSetting(f"{PREFIX}_JWKS_PATH")
SWAN_CLUSTER_CONFIG_PATH = requiredSetting(f"{PREFIX}_SWAN_CLUSTER_CONFIG_PATH")
OS_RELATED_DIR_PATH = requiredSetting(f"{PREFIX}_OS_RELATED_DIR_PATH")
OS_CONFIGS_HOOK_COMMAND = requiredSetting(f"{PREFIX}_OS_CONFIGS_HOOK_COMMAND")
# the command run through sudo for the strongSwan sessions, where the service has no access to the charon socket
SWAN_COMMAND = os.environ.get(f"{PREFIX}_SWAN_COMMAND")
CORS_ORIGINS = [origin.strip() for origin in requiredSetting(f"{PREFIX}_CORS_ORIGINS").split(",")]

# the networks a login never reaches through another node, separated by spaces; a server may have none
try:
    DIRECT_NETWORKS = [ip_network(netText) for netText in os.environ.get(f"{PREFIX}_DIRECT_NETWORKS", "").split()]
except ValueError as formError:
    raise SystemExit(f"ERROR: {PREFIX}_DIRECT_NETWORKS: {formError}")

# the RADIUS users file, which IPsec and OpenVPN sign in against
if IPSEC_ENABLED or OVPN_ENABLED:
    CREDENTIALS_EXPORT_PATH = requiredSetting(f"{PREFIX}_CREDENTIALS_EXPORT_PATH")

if IPSEC_ENABLED:
    SWAN_VPN_POOL_IPV6 = poolNetwork(f"{PREFIX}_SWAN_VPN_POOL_IPV6", 80)
    SWAN_VPN_POOL_IPV4 = poolNetwork(f"{PREFIX}_SWAN_VPN_POOL_IPV4", 16)

if OVPN_ENABLED:
    OVPN_SERVER_HOST = requiredSetting(f"{PREFIX}_OPENVPN_SERVER_HOST")
    OVPN_UDP_PORT = requiredSetting(f"{PREFIX}_OPENVPN_UDP_PORT")
    OVPN_TCP_PORT = requiredSetting(f"{PREFIX}_OPENVPN_TCP_PORT")
    OVPN_CA_PATH = requiredSetting(f"{PREFIX}_OPENVPN_CA_PATH")
    OVPN_TLS_CRYPT_PATH = requiredSetting(f"{PREFIX}_OPENVPN_TLS_CRYPT_PATH")
    OVPN_UDP_CCD_PATH = requiredSetting(f"{PREFIX}_OPENVPN_UDP_CCD_PATH")
    OVPN_TCP_CCD_PATH = requiredSetting(f"{PREFIX}_OPENVPN_TCP_CCD_PATH")
    OVPN_UDP_MANAGEMENT_PATH = requiredSetting(f"{PREFIX}_OPENVPN_UDP_MANAGEMENT_PATH")
    OVPN_TCP_MANAGEMENT_PATH = requiredSetting(f"{PREFIX}_OPENVPN_TCP_MANAGEMENT_PATH")
    OVPN_UDP_VPN_POOL_IPV4 = poolNetwork(f"{PREFIX}_OPENVPN_UDP_VPN_POOL_IPV4", 16)
    OVPN_UDP_VPN_POOL_IPV6 = poolNetwork(f"{PREFIX}_OPENVPN_UDP_VPN_POOL_IPV6", 80)
    OVPN_TCP_VPN_POOL_IPV4 = poolNetwork(f"{PREFIX}_OPENVPN_TCP_VPN_POOL_IPV4", 16)
    OVPN_TCP_VPN_POOL_IPV6 = poolNetwork(f"{PREFIX}_OPENVPN_TCP_VPN_POOL_IPV6", 80)
    if OVPN_UDP_VPN_POOL_IPV4.overlaps(OVPN_TCP_VPN_POOL_IPV4) or OVPN_UDP_VPN_POOL_IPV6.overlaps(OVPN_TCP_VPN_POOL_IPV6):
        raise SystemExit("ERROR: the OpenVPN pools of UDP and of TCP overlap")

if WG_ENABLED:
    WG_CONFIG_PATH = requiredSetting(f"{PREFIX}_WG_CONFIG_PATH")
    WG_SERVER_PRIVATE = requiredSetting(f"{PREFIX}_WG_SERVER_PRIVATE")
    WG_SERVER_HOST = requiredSetting(f"{PREFIX}_WG_SERVER_HOST")
    WG_SERVER_PORT = requiredSetting(f"{PREFIX}_WG_SERVER_PORT")
    WG_HANDSHAKE_TIME = int(os.environ.get(f"{PREFIX}_WG_HANDSHAKE_TIME", 3))
    WG_VPN_POOL_IPV6 = poolNetwork(f"{PREFIX}_WG_VPN_POOL_IPV6", 80)
    WG_VPN_POOL_IPV4 = poolNetwork(f"{PREFIX}_WG_VPN_POOL_IPV4", 16)

if AWG_ENABLED:
    AWG_CONFIG_PATH = requiredSetting(f"{PREFIX}_AWG_CONFIG_PATH")
    AWG_SERVER_PRIVATE = requiredSetting(f"{PREFIX}_AWG_SERVER_PRIVATE")
    AWG_SERVER_HOST = requiredSetting(f"{PREFIX}_AWG_SERVER_HOST")
    AWG_SERVER_PORT = requiredSetting(f"{PREFIX}_AWG_SERVER_PORT")
    AWG_HANDSHAKE_TIME = int(os.environ.get(f"{PREFIX}_AWG_HANDSHAKE_TIME", 3))
    AWG_VPN_POOL_IPV4 = poolNetwork(f"{PREFIX}_AWG_VPN_POOL_IPV4", 16)
    AWG_VPN_POOL_IPV6 = poolNetwork(f"{PREFIX}_AWG_VPN_POOL_IPV6", 80)
    AWG_JC = int(requiredSetting(f"{PREFIX}_AWG_JC"))
    AWG_JMIN = int(requiredSetting(f"{PREFIX}_AWG_JMIN"))
    AWG_JMAX = int(requiredSetting(f"{PREFIX}_AWG_JMAX"))
    AWG_S1 = int(requiredSetting(f"{PREFIX}_AWG_S1"))
    AWG_S2 = int(requiredSetting(f"{PREFIX}_AWG_S2"))
    AWG_H1 = int(requiredSetting(f"{PREFIX}_AWG_H1"))
    AWG_H2 = int(requiredSetting(f"{PREFIX}_AWG_H2"))
    AWG_H3 = int(requiredSetting(f"{PREFIX}_AWG_H3"))
    AWG_H4 = int(requiredSetting(f"{PREFIX}_AWG_H4"))
