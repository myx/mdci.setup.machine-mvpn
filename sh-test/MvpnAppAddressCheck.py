"""The address of an offset in each pool.

Run by MvpnAppAddressCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.
"""

import importlib
import os
import sys

failCount = 0

# the settings every start of the application needs, with no default
os.environ.update({"MVPN_IPSEC_ENABLED": "true", "MVPN_WG_ENABLED": "true", "MVPN_AWG_ENABLED": "true",
                   "MVPN_OPENVPN_ENABLED": "false", "MVPN_ACCOUNTS_STORAGE_PATH": "/nonexistent-accounts",
                   "MVPN_JWKS_PATH": "/nonexistent-jwks.json", "MVPN_LOCK_FILE_PATH": "/nonexistent.lock",
                   "MVPN_SWAN_CLUSTER_CONFIG_PATH": "/nonexistent-cluster.conf",
                   "MVPN_OS_RELATED_DIR_PATH": "/nonexistent-data", "MVPN_OS_CONFIGS_HOOK_COMMAND": "/bin/true",
                   "MVPN_CORS_ORIGINS": "https://portal.example.test",
                   "MVPN_CREDENTIALS_EXPORT_PATH": "/nonexistent-users", "MVPN_WG_CONFIG_PATH": "/nonexistent-wg0.conf",
                   "MVPN_WG_SERVER_PRIVATE": "wg-server-key", "MVPN_WG_SERVER_HOST": "vpn.example.test",
                   "MVPN_WG_SERVER_PORT": "40127", "MVPN_WG_VPN_POOL_IPV4": "10.21.0.0/16",
                   "MVPN_WG_VPN_POOL_IPV6": "fd00:21::/80", "MVPN_SWAN_VPN_POOL_IPV4": "10.20.0.0/16",
                   "MVPN_SWAN_VPN_POOL_IPV6": "fd00:20::/80", "MVPN_AWG_CONFIG_PATH": "/nonexistent-awg0.conf",
                   "MVPN_AWG_SERVER_PRIVATE": "awg-server-key", "MVPN_AWG_SERVER_HOST": "vpn.example.test",
                   "MVPN_AWG_SERVER_PORT": "40128", "MVPN_AWG_VPN_POOL_IPV4": "10.22.0.0/16",
                   "MVPN_AWG_VPN_POOL_IPV6": "fd00:22::/80", "MVPN_AWG_JC": "11", "MVPN_AWG_JMIN": "22",
                   "MVPN_AWG_JMAX": "33", "MVPN_AWG_S1": "44", "MVPN_AWG_S2": "55", "MVPN_AWG_H1": "66",
                   "MVPN_AWG_H2": "77", "MVPN_AWG_H3": "88", "MVPN_AWG_H4": "99"})


def checkRow(rowTitle, rowHolds):
    global failCount
    print(("ok   " if rowHolds else "FAIL ") + rowTitle)
    failCount += 0 if rowHolds else 1


def dhcpOf(poolValues):
    """The address module as a server reads it with these pools in the environment."""
    for poolName, poolValue in poolValues.items():
        os.environ[poolName] = poolValue
    import vpnmanager.config
    import vpnmanager.domain.dhcp as dhcpModule
    importlib.reload(vpnmanager.config)
    return importlib.reload(dhcpModule)


dhcp = dhcpOf({
    "MVPN_SWAN_VPN_POOL_IPV4": "10.20.0.0/16",
    "MVPN_SWAN_VPN_POOL_IPV6": "fd00:20::/80",
    "MVPN_WG_VPN_POOL_IPV4": "10.21.0.0/16",
    "MVPN_WG_VPN_POOL_IPV6": "fd00:21::/80",
    "MVPN_AWG_VPN_POOL_IPV4": "10.22.0.0/16",
    "MVPN_AWG_VPN_POOL_IPV6": "fd00:22::/80",
})

checkRow("the IPsec IPv4 address of offset 1 is the first host of the pool",
         str(dhcp.get_ipv4_by_offset(1)) == "10.20.0.1")
checkRow("the IPsec IPv4 address of offset 2 steps by one",
         str(dhcp.get_ipv4_by_offset(2)) == "10.20.0.2")
checkRow("the IPsec IPv6 address of offset 1 is offset shifted into the fourth hextet",
         str(dhcp.get_ipv6_by_offset(1)) == "fd00:20::1:0:1")
checkRow("the IPsec IPv6 address of offset 2 steps the same way",
         str(dhcp.get_ipv6_by_offset(2)) == "fd00:20::2:0:1")
checkRow("the WireGuard IPv4 address of offset 1 is in the WireGuard pool",
         str(dhcp.get_wg_ipv4_by_offset(1)) == "10.21.0.1")
checkRow("the WireGuard IPv6 address of offset 1 is in the WireGuard IPv6 pool",
         str(dhcp.get_wg_ipv6_by_offset(1)) == "fd00:21::1:0:1")
checkRow("the AmneziaWG IPv4 address of offset 1 is in the AmneziaWG pool",
         str(dhcp.get_awg_ipv4_by_offset(1)) == "10.22.0.1")
checkRow("the AmneziaWG IPv6 address of offset 1 is in the AmneziaWG IPv6 pool",
         str(dhcp.get_awg_ipv6_by_offset(1)) == "fd00:22::1:0:1")
checkRow("the same offset gives an address in each of the three pools",
         len({str(dhcp.get_ipv4_by_offset(1)), str(dhcp.get_wg_ipv4_by_offset(1)), str(dhcp.get_awg_ipv4_by_offset(1))}) == 3
         and len({str(dhcp.get_ipv6_by_offset(1)), str(dhcp.get_wg_ipv6_by_offset(1)), str(dhcp.get_awg_ipv6_by_offset(1))}) == 3)

dhcp = dhcpOf({
    "MVPN_SWAN_VPN_POOL_IPV4": "10.31.0.0",
    "MVPN_SWAN_VPN_POOL_IPV6": "fd00:30::",
})
checkRow("an IPv4 pool with no prefix takes /16, and offset 1 is its first host",
         str(dhcp.get_ipv4_by_offset(1)) == "10.31.0.1")
checkRow("an IPv6 pool with no prefix takes /80, and offset 1 is its first host",
         str(dhcp.get_ipv6_by_offset(1)) == "fd00:30::1:0:1")

print(str(failCount) + " failed")
sys.exit(1 if failCount else 0)
