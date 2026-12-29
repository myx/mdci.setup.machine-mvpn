import subprocess
import vpnmanager.config
from vpnmanager.domain.awg_commands import get_publickey as awg_get_publickey
from vpnmanager.domain.dhcp import get_awg_ipv4_by_offset, get_tunnel_networks
from vpnmanager.domain.wireguard_service import WGService


AWG_PEER_COMMAND = '/usr/local/sbin/mvpn-awg-peer'


class AWGService(WGService):

    def __init__(self):
        super().__init__(config_path=getattr(vpnmanager.config, 'AWG_CONFIG_PATH', None))

    def create_peer(self, username, private_key, offset, blocked):
        self.read_file()
        public_key = awg_get_publickey(private_key)
        if not public_key:
            raise ValueError("Public key can't be empty!")
        try:
            self.get_peer(public_key)
        except KeyError:
            self.add_peer(public_key, f'#{username}')
            self.add_attr(public_key, 'AllowedIPs', str(get_awg_ipv4_by_offset(offset)) + '/32')
        if blocked:
            self.disable_peer(public_key)
        self.write_file()
        # awg set would let a blocked login in again
        if self.get_peer_enabled(public_key):
            subprocess.run(['sudo', AWG_PEER_COMMAND, 'add', public_key, f'{get_awg_ipv4_by_offset(offset)}/32'], check=True)

    def delete_peer(self, private_key):
        self.read_file()
        public_key = awg_get_publickey(private_key)
        if public_key in self.peers:
            self.del_peer(public_key)
        self.write_file()
        subprocess.run(['sudo', AWG_PEER_COMMAND, 'remove', public_key], check=True)

    def block_peer(self, private_key):
        self.read_file()
        public_key = awg_get_publickey(private_key)
        self.disable_peer(public_key)
        self.write_file()
        subprocess.run(['sudo', AWG_PEER_COMMAND, 'remove', public_key], check=True)

    def unblock_peer(self, private_key):
        self.read_file()
        public_key = awg_get_publickey(private_key)
        self.enable_peer(public_key)
        peer = self.get_peer(public_key)
        allowed_ips = peer.get('AllowedIPs', '')
        if isinstance(allowed_ips, list):
            allowed_ips = ','.join(str(ip) for ip in allowed_ips)
        self.write_file()
        if allowed_ips:
            subprocess.run(['sudo', AWG_PEER_COMMAND, 'add', public_key, allowed_ips], check=True)

    def fill(self, username, private_key, offset, blocked=None):
        public_key = awg_get_publickey(private_key)
        if not public_key:
            return
        self.add_peer(public_key, f'#{username}')
        self.add_attr(public_key, 'AllowedIPs', str(get_awg_ipv4_by_offset(offset)) + '/32')
        if blocked:
            self.disable_peer(public_key)

    def get_user_config(self, private_key) -> str:
        public_key = awg_get_publickey(private_key)
        server_public_key = awg_get_publickey(vpnmanager.config.AWG_SERVER_PRIVATE)
        self.read_file()
        peer = self.get_peer(public_key)
        allowed_ips = peer["AllowedIPs"]
        config_lines = [
            '[Interface]',
            f'Address = {", ".join(allowed_ips) if isinstance(allowed_ips, list) else str(allowed_ips)}',
            f'PrivateKey = {private_key}',
            'DNS = 8.8.8.8, 8.8.4.4',
            f'Jc = {vpnmanager.config.AWG_JC}',
            f'Jmin = {vpnmanager.config.AWG_JMIN}',
            f'Jmax = {vpnmanager.config.AWG_JMAX}',
            f'S1 = {vpnmanager.config.AWG_S1}',
            f'S2 = {vpnmanager.config.AWG_S2}',
            f'H1 = {vpnmanager.config.AWG_H1}',
            f'H2 = {vpnmanager.config.AWG_H2}',
            f'H3 = {vpnmanager.config.AWG_H3}',
            f'H4 = {vpnmanager.config.AWG_H4}',
            '',
            '[Peer]',
            f'PublicKey = {server_public_key}',
            f'Endpoint = {vpnmanager.config.AWG_SERVER_HOST}:{vpnmanager.config.AWG_SERVER_PORT}',
            f'AllowedIPs = {get_tunnel_networks()}',
            'PersistentKeepalive = 30',
        ]
        return '\n'.join(config_lines)
