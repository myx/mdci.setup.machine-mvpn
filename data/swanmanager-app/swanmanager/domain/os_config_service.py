import json
import os
import socket
import subprocess
import time
from os.path import getmtime

from swanmanager import config
from swanmanager.domain.dhcp import get_awg_ipv6_by_offset, get_ipv4_by_offset, get_ipv6_by_offset, get_wg_ipv4_by_offset, get_wg_ipv6_by_offset, get_awg_ipv4_by_offset
from swanmanager.util.atomic import AtomicOpen


class OsConfigService:
    _instance = None
    _hostname = socket.gethostname()
    _cluster_config_dict = None
    _cluster_config_last_read = 0
    _last_generated = 0
    _last_generated_filepath = os.path.join(config.OS_RELATED_DIR_PATH, 'last-generated.txt')

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super(OsConfigService, cls).__new__(cls, *args, **kwargs)
        return cls._instance

    def get_tinc_hosts(self):
        return [host for host in self._cluster_config_dict if host != self._hostname]

    def read_cluster_config(self):
        if self._cluster_config_dict is None or getmtime(config.SWAN_CLUSTER_CONFIG_PATH) > self._cluster_config_last_read:
            with AtomicOpen(config.SWAN_CLUSTER_CONFIG_PATH, 'r') as file:
                self._cluster_config_dict = json.load(file).get('tinc')
            self._cluster_config_last_read = getmtime(config.SWAN_CLUSTER_CONFIG_PATH)
            print('Read cluster config')

    def check_last_generated(self):
        if not os.path.exists(self._last_generated_filepath):
            with AtomicOpen(self._last_generated_filepath, 'w') as file:
                file.write(str(time.time()))
            print('Write last generated file', self._last_generated_filepath)
        else:
            self._last_generated = getmtime(self._last_generated_filepath)

    def generate_all_configs(self):
        print('Generating OS related files')

        self.check_last_generated()
        self.read_cluster_config()

        if getmtime(config.SWAN_CLUSTER_CONFIG_PATH) <= self._last_generated and getmtime(config.ACCOUNTS_STORAGE_PATH) <= self._last_generated:
            return print('Nothing has changed, the OS files are up to date')

        if (curr_host_conf := self._cluster_config_dict.get(self._hostname)) is None:
            return print(f'Myself {self._hostname} not found in {config.SWAN_CLUSTER_CONFIG_PATH}')

        logins = [x for x in self._all_logins()]

        self._generate_myself_config(curr_host_conf)
        self._generate_neighbours_configs()
        self._generate_ip4_rules(logins)
        self._generate_ip6_rules(logins)

        with AtomicOpen(self._last_generated_filepath, 'w') as file:
            file.write(str(time.time()))

        subprocess.run(config.OS_CONFIGS_HOOK_COMMAND, shell=True, check=True)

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

            ipv4 = get_ipv4_by_offset(login['offset'])
            lines.append(f'{ipv4} {node_exit["ip"]} # {login["exit-node"]} {login["id"]} ipsec')

            ipv4_wg = get_wg_ipv4_by_offset(login['offset'])
            lines.append(f'{ipv4_wg} {node_exit["ip"]} # {login["exit-node"]} {login["id"]} wg')

            ipv4_awg = get_awg_ipv4_by_offset(login['offset'])
            lines.append(f'{ipv4_awg} {node_exit["ip"]} # {login["exit-node"]} {login["id"]} awg')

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

            ipv6 = get_ipv6_by_offset(login['offset'])
            lines.append(f'{ipv6} {node_exit["ip6"]} # {login["exit-node"]} {login["id"]} ipsec')

            ipv6_wg = get_wg_ipv6_by_offset(login['offset'])
            lines.append(f'{ipv6_wg} {node_exit["ip6"]} # {login["exit-node"]} {login["id"]} wg')

            ipv6_awg = get_awg_ipv6_by_offset(login['offset'])
            lines.append(f'{ipv6_awg} {node_exit["ip6"]} # {login["exit-node"]} {login["id"]} awg')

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
