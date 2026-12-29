import json
import logging
import os
import secrets
import sys
from contextlib import redirect_stdout
from datetime import datetime, timedelta
from os import scandir

sys.path.insert(0, '/usr/local/vpnmanager')

import click

from vpnmanager.domain.accounts_storage import AccountsStorage
from vpnmanager.domain.wireguard_commands import get_publickey
from vpnmanager.domain.awg_commands import get_publickey as awg_get_publickey
from vpnmanager.util.atomic import AtomicOpen

from vpnmanager.domain.swan_operations import get_sas
from vpnmanager.util.changelock import accountChangeLock

# logging.basicConfig(filename='/tmp/swanamanger.log', level=logging.DEBUG)
logger = logging.getLogger()


@click.group()
def vpnmanager():
    pass


@vpnmanager.command()
@click.argument('user')
@click.argument('device')
@click.option('--exit', 'exit_node', help='the mesh node the login leaves to the Internet through')
@click.option('--password-stdin', is_flag=True, help='take the password from the first input line, and do not print it')
def login(user, device, exit_node, password_stdin):
    """Makes the login <user>-<device>, or resets its password, and prints what its device needs."""
    import vpnmanager.config
    from vpnmanager.domain.os_config_service import OsConfigService
    from vpnmanager.schemas.swan import SwanCreate

    login_id = f'{user}-{device}'
    password = sys.stdin.readline().rstrip('\n') if password_stdin else secrets.token_urlsafe(24)
    storage = AccountsStorage()
    try:
        SwanCreate(kind='swan_create', user_id=user, slug=device, secret=password, exit_node=exit_node)
        if exit_node is not None:
            os_config = OsConfigService()
            mesh_nodes = []
            if os.path.exists(vpnmanager.config.SWAN_CLUSTER_CONFIG_PATH):
                with redirect_stdout(sys.stderr):
                    os_config.read_cluster_config()
                mesh_nodes = [*os_config.get_tinc_hosts(), os_config._hostname]
            if exit_node not in mesh_nodes:
                raise ValueError(f'{exit_node} is no node of the mesh of this node')
        stored = storage.read(user).get(login_id, {})
        # stdout is for what the user of the command gets
        with redirect_stdout(sys.stderr):
            storage.write(stored.get('user-id') or user, user, device, password, exit_node or stored.get('exit-node'))
    except ValueError as refusal:
        raise SystemExit(f'ERROR: {refusal}')

    print(f'login: {login_id}')
    if not password_stdin:
        print(f'password: {password}')
    if storage.read(user)[login_id]['blocked']:
        print('the login is blocked, and stays blocked')
        return
    if vpnmanager.config.IPSEC_ENABLED:
        print(f'IKEv2: the user name {login_id}, with the password of the login')
    for protocol_name, protocol_on, profile_call in (('WireGuard', vpnmanager.config.WG_ENABLED, storage.wg_config),
                                                     ('AmneziaWG', vpnmanager.config.AWG_ENABLED, storage.awg_config),
                                                     ('OpenVPN', vpnmanager.config.OVPN_ENABLED, storage.ovpn_config)):
        if protocol_on:
            print(f'--- {protocol_name} profile ---')
            print(profile_call(user, login_id).rstrip('\n'))


@vpnmanager.command()
def update_last_ipsec_login():
    import vpnmanager.config
    if not vpnmanager.config.IPSEC_ENABLED:
        return
    storage = AccountsStorage()
    for sa in get_sas():
        for connection, sas in sa.items():
            if 'remote-eap-id' in sas:
                remote_id = sas['remote-eap-id'].decode()
            else:
                remote_id = sas['remote-id'].decode()

            print(remote_id)

            # an SA still connecting has no login time yet
            if "-" in remote_id and 'established' in sas:
                username, slug = remote_id.split('-', maxsplit=1)
                storage.set_last_ipsec_login(username, slug, (datetime.now() - timedelta(seconds=int(sas['established']))).timestamp())


@vpnmanager.command()
def update_last_wg_login():
    import vpnmanager.config
    if not vpnmanager.config.WG_ENABLED:
        return
    storage = AccountsStorage()
    handshakes = storage.get_wg_latest_handshake()
    transfers = storage.get_wg_transfer()
    statuses = storage.get_wg_status()
    for login in storage.all_logins():
        public_key = get_publickey(login['wg-private'])
        handshake = handshakes.get(public_key)
        if handshake and handshake > int(login.get('last-login-wg-at', 0)):
            print('last_login', login['id'], sep=' ')
            username, alias = login['id'].split('-', maxsplit=1)
            storage.set_last_wg_login(username, alias, handshake)

        transfer = transfers.get(public_key)
        if statuses.get(public_key) == 'offline' and transfer and (transfer['tx'] != int(login.get('wg-total-sent', 0)) or transfer['rx'] != int(login.get('wg-total-receive', 0))):
            print('transfer', login['id'], sep=' ')
            username, alias = login['id'].split('-', maxsplit=1)
            storage.set_total_wg_transfer(username, alias, transfer)


@vpnmanager.command()
def update_last_awg_login():
    import vpnmanager.config
    if not vpnmanager.config.AWG_ENABLED:
        return
    storage = AccountsStorage()
    handshakes = storage.get_awg_latest_handshake()
    transfers = storage.get_awg_transfer()
    statuses = storage.get_awg_status()
    for login in storage.all_logins():
        if not login.get('awg-private'):
            continue
        public_key = awg_get_publickey(login['awg-private'])
        handshake = handshakes.get(public_key)
        if handshake and handshake > int(login.get('last-login-awg-at', 0)):
            print('last_login', login['id'], sep=' ')
            username, alias = login['id'].split('-', maxsplit=1)
            storage.set_last_awg_login(username, alias, handshake)

        transfer = transfers.get(public_key)
        if statuses.get(public_key) == 'offline' and transfer and (
            transfer['tx'] != int(login.get('awg-total-sent', 0)) or
            transfer['rx'] != int(login.get('awg-total-receive', 0))
        ):
            print('transfer', login['id'], sep=' ')
            username, alias = login['id'].split('-', maxsplit=1)
            storage.set_total_awg_transfer(username, alias, transfer)


@vpnmanager.command()
def fill_stores_from_accounts():
    AccountsStorage.fill_stores_from_accounts()


@vpnmanager.command()
def rewrite_all_ip_offsets():
    if click.confirm('All offsets will be overwritten. Do you want to continue?'):
        with accountChangeLock():
            account_storage = AccountsStorage()
            offset = 1
            for file in scandir(account_storage.dir_path):
                if file.is_file() and file.name.endswith(".account.json"):
                    with AtomicOpen(file.path, 'r') as account_file:
                        account = json.load(account_file)

                    for key in account:
                        account[key]['offset'] = offset
                        offset += 1

                    with AtomicOpen(file.path, 'w') as file2:
                        file2.write(json.dumps(account, indent=4))

            os.utime(account_storage.dir_path)


if __name__ == '__main__':
    vpnmanager()
