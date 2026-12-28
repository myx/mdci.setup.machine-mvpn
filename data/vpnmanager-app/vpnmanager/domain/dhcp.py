import vpnmanager.config


def get_ipv6_by_offset(offset):
    return vpnmanager.config.SWAN_VPN_POOL_IPV6.network_address + (offset << 32) + 1


def get_ipv4_by_offset(offset):
    return vpnmanager.config.SWAN_VPN_POOL_IPV4.network_address + offset


def get_wg_ipv6_by_offset(offset):
    return vpnmanager.config.WG_VPN_POOL_IPV6.network_address + (offset << 32) + 1


def get_wg_ipv4_by_offset(offset):
    return vpnmanager.config.WG_VPN_POOL_IPV4.network_address + offset


def get_awg_ipv6_by_offset(offset):
    return vpnmanager.config.AWG_VPN_POOL_IPV6.network_address + (offset << 32) + 1


def get_awg_ipv4_by_offset(offset):
    return vpnmanager.config.AWG_VPN_POOL_IPV4.network_address + offset
