import json
import logging
import os
import sys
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
