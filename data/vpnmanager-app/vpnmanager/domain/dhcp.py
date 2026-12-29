from ipaddress import ip_network

import vpnmanager.config


def get_tunnel_networks():
    """Every address but the direct networks, as the AllowedIPs line of a tunnel profile says it."""
    kept_networks = [ip_network('0.0.0.0/0'), ip_network('::/0')]
    for direct_net in vpnmanager.config.DIRECT_NETWORKS:
        cut_networks = []
        for kept_net in kept_networks:
            if kept_net.version != direct_net.version or not kept_net.overlaps(direct_net):
                cut_networks.append(kept_net)
            elif direct_net.prefixlen > kept_net.prefixlen:
                cut_networks.extend(kept_net.address_exclude(direct_net))
        kept_networks = cut_networks
    return ', '.join(str(kept_net) for kept_net in sorted(kept_networks, key=lambda sort_net: (sort_net.version, sort_net)))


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
