from swanmanager.config import SWAN_VPN_POOL_IPV6, SWAN_VPN_POOL_IPV4, WG_VPN_POOL_IPV6, WG_VPN_POOL_IPV4, AWG_VPN_POOL_IPV4, AWG_VPN_POOL_IPV6


def get_ipv6_by_offset(offset):
    return SWAN_VPN_POOL_IPV6.network_address + (offset << 32) + 1


def get_ipv4_by_offset(offset):
    return SWAN_VPN_POOL_IPV4.network_address + offset


def get_wg_ipv6_by_offset(offset):
    return WG_VPN_POOL_IPV6.network_address + (offset << 32) + 1


def get_wg_ipv4_by_offset(offset):
    return WG_VPN_POOL_IPV4.network_address + offset


def get_awg_ipv6_by_offset(offset):
    return AWG_VPN_POOL_IPV6.network_address + (offset << 32) + 1


def get_awg_ipv4_by_offset(offset):
    return AWG_VPN_POOL_IPV4.network_address + offset
