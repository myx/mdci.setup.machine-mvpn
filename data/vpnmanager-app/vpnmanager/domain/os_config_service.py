import json
import os
import socket
import subprocess
import time
from os.path import getmtime

from vpnmanager import config
from vpnmanager.domain import openvpn_service
from vpnmanager.domain.dhcp import get_awg_ipv6_by_offset, get_ipv4_by_offset, get_ipv6_by_offset, get_wg_ipv4_by_offset, get_wg_ipv6_by_offset, get_awg_ipv4_by_offset
from vpnmanager.util.atomic import AtomicOpen


class OsConfigService:
    _instance = None
    _hostname = socket.gethostname()
    _cluster_config_dict = None
    _cluster_config_last_read = 0
    _last_generated_filepath = os.path.join(config.OS_RELATED_DIR_PATH, 'last-generated.txt')

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super(OsConfigService, cls).__new__(cls, *args, **kwargs)
        return cls._instance

    def get_tinc_hosts(self):
        return [host for host in self._cluster_config_dict or {} if host != self._hostname]

    def read_cluster_config(self):
        if self._cluster_config_dict is None or getmtime(config.SWAN_CLUSTER_CONFIG_PATH) > self._cluster_config_last_read:
            with AtomicOpen(config.SWAN_CLUSTER_CONFIG_PATH, 'r') as file:
                self._cluster_config_dict = json.load(file).get('tinc') or {}
            self._cluster_config_last_read = getmtime(config.SWAN_CLUSTER_CONFIG_PATH)
            print('Read cluster config')

    def generate_all_configs(self, at_start=False):
        print('Generating OS related files')

        # stamped only when the hook succeeded, so that a failed run is done again
        last_generated = getmtime(self._last_generated_filepath) if os.path.exists(self._last_generated_filepath) else 0

        # a server in no mesh is given no list
        list_time = 0
        if os.path.exists(config.SWAN_CLUSTER_CONFIG_PATH):
            self.read_cluster_config()
            list_time = getmtime(config.SWAN_CLUSTER_CONFIG_PATH)

        # a start always runs: a reboot empties the exit tables the hook loads
        if not at_start and list_time <= last_generated and getmtime(config.ACCOUNTS_STORAGE_PATH) <= last_generated:
            return print('Nothing has changed, the OS files are up to date')

        # the hook applies the accounts to the services, so it runs on every server: the exit rules need the mesh
        logins = []
        if (curr_host_conf := (self._cluster_config_dict or {}).get(self._hostname)) is None:
            print(f'Myself {self._hostname} is in no mesh: no mesh files and no exit rules')
        else:
            logins = list(self._all_logins())
            self._generate_myself_config(curr_host_conf)
            self._generate_neighbours_configs()

        self._generate_ip4_rules(logins)
        self._generate_ip6_rules(logins)

        subprocess.run(config.OS_CONFIGS_HOOK_COMMAND, shell=True, check=True)

        with AtomicOpen(self._last_generated_filepath, 'w') as file:
            file.write(str(time.time()))

    def _generate_myself_config(self, host):
        with AtomicOpen(os.path.join(config.OS_RELATED_DIR_PATH, 'myself.txt'), 'w') as file:
            file.write(f'{self._hostname} {host["ip"]} {host["ip6"]} {host["subnet"]} {host["subnet6"]} {host["key"]}\n')
        print('Write to', os.path.join(config.OS_RELATED_DIR_PATH, 'myself.txt'))

    def _generate_neighbours_configs(self):
        lines = []
        for hostname, host in self._cluster_config_dict.items():
            if hostname != self._hostname:
                lines.append(f'{hostname} {host["ip"]} {host["ip6"]} {host["subnet"]} {host["subnet6"]} {host["key"]}')

        with AtomicOpen(os.path.join(config.OS_RELATED_DIR_PATH, 'neighbours.txt'), 'w') as file:
            file.writelines(line + '\n' for line in lines)
        print('Write to', os.path.join(config.OS_RELATED_DIR_PATH, 'neighbours.txt'))

    def _generate_ip4_rules(self, logins):
        lines = []
        for login in logins:
            if not login.get('exit-node'):
                continue

            node_exit = self._cluster_config_dict.get(login['exit-node'])
            if node_exit is None or login['exit-node'] == self._hostname:
                continue

            if config.IPSEC_ENABLED:
                ipv4 = get_ipv4_by_offset(login['offset'])
                lines.append(f'{ipv4} {node_exit["ip"]} # {login["exit-node"]} {login["id"]} ipsec')

            if config.WG_ENABLED:
                ipv4_wg = get_wg_ipv4_by_offset(login['offset'])
                lines.append(f'{ipv4_wg} {node_exit["ip"]} # {login["exit-node"]} {login["id"]} wg')

            if config.AWG_ENABLED:
                ipv4_awg = get_awg_ipv4_by_offset(login['offset'])
                lines.append(f'{ipv4_awg} {node_exit["ip"]} # {login["exit-node"]} {login["id"]} awg')

            if config.OVPN_ENABLED:
                for ipv4_ovpn, _ in openvpn_service.login_addresses(login['offset']):
                    lines.append(f'{ipv4_ovpn} {node_exit["ip"]} # {login["exit-node"]} {login["id"]} ovpn')

        with AtomicOpen(os.path.join(config.OS_RELATED_DIR_PATH, 'ip4-rules.txt'), 'w') as file:
            file.writelines(line + '\n' for line in lines)
        print('Write to', os.path.join(config.OS_RELATED_DIR_PATH, 'ip4-rules.txt'))

    def _generate_ip6_rules(self, logins):
        lines = []
        for login in logins:
            if not login.get('exit-node'):
                continue

            node_exit = self._cluster_config_dict.get(login['exit-node'])

            if node_exit is None or login['exit-node'] == self._hostname:
                continue

            if config.IPSEC_ENABLED:
                ipv6 = get_ipv6_by_offset(login['offset'])
                lines.append(f'{ipv6} {node_exit["ip6"]} # {login["exit-node"]} {login["id"]} ipsec')

            if config.WG_ENABLED:
                ipv6_wg = get_wg_ipv6_by_offset(login['offset'])
                lines.append(f'{ipv6_wg} {node_exit["ip6"]} # {login["exit-node"]} {login["id"]} wg')

            if config.AWG_ENABLED:
                ipv6_awg = get_awg_ipv6_by_offset(login['offset'])
                lines.append(f'{ipv6_awg} {node_exit["ip6"]} # {login["exit-node"]} {login["id"]} awg')

            if config.OVPN_ENABLED:
                for _, ipv6_ovpn in openvpn_service.login_addresses(login['offset']):
                    lines.append(f'{ipv6_ovpn} {node_exit["ip6"]} # {login["exit-node"]} {login["id"]} ovpn')

        with AtomicOpen(os.path.join(config.OS_RELATED_DIR_PATH, 'ip6-rules.txt'), 'w') as file:
            file.writelines(line + '\n' for line in lines)
        print('Write to', os.path.join(config.OS_RELATED_DIR_PATH, 'ip6-rules.txt'))

    @staticmethod
    def _all_logins():
        for file in os.scandir(config.ACCOUNTS_STORAGE_PATH):
            if file.is_file() and file.name.endswith(".account.json"):
                with AtomicOpen(file.path, 'r') as account_file:
                    account = json.load(account_file)
                for login in account.values():
                    yield login
