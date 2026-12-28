import json
import os
import time
from datetime import datetime, timedelta
from os import scandir
from os.path import getmtime

import vpnmanager.config
from vpnmanager.domain.authoriztion_provider import AuthFailed
from vpnmanager.domain.credentials_storage import CredentialsStorage
from vpnmanager.domain.os_config_service import OsConfigService
from vpnmanager.domain.wireguard_commands import generate_privatekey, get_publickey
from vpnmanager.domain.wireguard_service import WGService
from vpnmanager.domain.awg_commands import generate_privatekey as awg_generate_privatekey, get_publickey as awg_get_publickey
from vpnmanager.domain.awg_service import AWGService
from vpnmanager.util.atomic import AtomicOpen
from vpnmanager.util.changelock import accountChangeLock

raddb_storage = CredentialsStorage()
wg_service = WGService()
awg_service = AWGService()
os_config_service = OsConfigService()


class AccountsStorage:
    def __init__(self, dir_path=None):
        self.dir_path = dir_path or vpnmanager.config.ACCOUNTS_STORAGE_PATH
        self._folder_last_read = 0
        self.all_user_logins = []

    def account_filepath(self, username):
        return os.path.join(self.dir_path, f'{username}.account.json')

    def read(self, username) -> dict:
        try:
            with AtomicOpen(self.account_filepath(username), 'r') as file:
                return json.load(file)
        except FileNotFoundError:
            return {}

    def read_accounts_and_check_access(self, username, swan_id, is_admin=False) -> dict:
        account_id = swan_id.split('-', maxsplit=1)[0]
        with AtomicOpen(self.account_filepath(account_id), 'r') as file:
            user_accounts = json.load(file)
        account = user_accounts[swan_id]
        if is_admin or username in [account_id, account.get('user-id'), account.get('created-by')]:
            return user_accounts
        raise AuthFailed

    def list_user_slugs(self, username=None):
        if getmtime(self.dir_path) > self._folder_last_read:
            self._folder_last_read = getmtime(self.dir_path)
            self.all_user_logins = [x for x in self.all_logins()]
        return [{
            'user_id': x.get('user-id', x['id'].split('-', maxsplit=1)[0]),
            'created_by': x.get('created-by', x['id'].split('-', maxsplit=1)[0]),
            'slug': x['id'].split('-', maxsplit=1)[1],
            'swan_id': x['id'],
            "exit_node": x.get('exit-node'),
            'swan_secret': x['ike-password'] if username else '*' * 8,
            'wg_public': get_publickey(x['wg-private']) if vpnmanager.config.WG_ENABLED and x.get('wg-private') else None,
            'awg_public': awg_get_publickey(x['awg-private']) if vpnmanager.config.AWG_ENABLED and x.get('awg-private') else None,
            'blocked': x['blocked'],
            'created_at': int(x['created-at']) if x['created-at'] else None,
            'blocked_at': int(x['blocked-at']) if x['blocked-at'] else None,
            'last_login_at': int(x['last-login-swan-at']) if x['last-login-swan-at'] else None,
            'wg_last_login_at': int(x['last-login-wg-at']) if x['last-login-wg-at'] else None,
            "wg_total_receive": x.get('wg-total-receive', 0),
            "wg_total_sent": x.get('wg-total-sent', 0),
            'awg_last_login_at': int(x['last-login-awg-at']) if x.get('last-login-awg-at') else None,
            "awg_total_receive": x.get('awg-total-receive', 0),
            "awg_total_sent": x.get('awg-total-sent', 0),
            'status': 'Unknown'
        } for x in self.all_user_logins if not username or x.get('user-id') == username or x['id'].split('-', maxsplit=1)[0] == username]

    def all_logins(self):
        for file in scandir(self.dir_path):
            if file.is_file() and file.name.endswith(".account.json"):
                with AtomicOpen(file.path, 'r') as account_file:
                    account = json.load(account_file)
                for login in account.values():
                    yield login

    def write(self, user_id, created_by, slug, secret, exit_node):
        with accountChangeLock():
            current_user_logins = self.read(created_by)
            key = f'{created_by}-{slug}'

            if key not in current_user_logins:
                current_user_logins[key] = {
                    "id": key,
                    "user-id": user_id,
                    "created-by": created_by,
                    "exit-node": exit_node,
                    "ike-password": secret,
                    "wg-private": generate_privatekey() if vpnmanager.config.WG_ENABLED else None,
                    "awg-private": awg_generate_privatekey() if vpnmanager.config.AWG_ENABLED else None,
                    "created-at": int(time.time()),
                    "last-login-swan-at": 0,
                    "last-login-wg-at": 0,
                    "wg-total-receive": 0,
                    "wg-total-sent": 0,
                    "last-login-awg-at": 0,
                    "awg-total-receive": 0,
                    "awg-total-sent": 0,
                    "offset": self.get_ip_offset(),
                    "profile": "default",
                    "blocked": None,
                    "blocked-at": None
                }
            else:
                curr_created_by = current_user_logins[key].get('created-by')
                if curr_created_by and created_by != curr_created_by:
                    raise AuthFailed

            current_user_logins[key]['ike-password'] = secret
            current_user_logins[key]['user-id'] = user_id
            current_user_logins[key]['created-by'] = created_by
            current_user_logins[key]['exit-node'] = exit_node

            self.write_to_file(created_by, current_user_logins)

            offset = current_user_logins[key]['offset']

            if vpnmanager.config.IPSEC_ENABLED:
                raddb_storage.write(created_by, slug, secret, offset)
            if vpnmanager.config.WG_ENABLED:
                wg_service.create_peer(key, current_user_logins[key]['wg-private'], offset)
            if vpnmanager.config.AWG_ENABLED and current_user_logins[key].get('awg-private'):
                awg_service.create_peer(key, current_user_logins[key]['awg-private'], offset)

            os_config_service.generate_all_configs()

    def write_to_file(self, username, account: dict):
        with AtomicOpen(self.account_filepath(username), 'w') as file:
            file.write(json.dumps(account, indent=4))
        os.utime(self.dir_path)

    def delete(self, username, swan_id, is_admin=False):
        with accountChangeLock():
            account_id = swan_id.split('-', maxsplit=1)[0]
            accounts = self.read_accounts_and_check_access(username, swan_id, is_admin)
            private = accounts[swan_id]['wg-private']
            awg_private = accounts[swan_id].get('awg-private')
            del accounts[swan_id]
            self.write_to_file(account_id, accounts)
            if vpnmanager.config.IPSEC_ENABLED:
                raddb_storage.delete(account_id, swan_id.split('-', maxsplit=1)[1])
            if vpnmanager.config.WG_ENABLED and private:
                wg_service.delete_peer(private)
            if vpnmanager.config.AWG_ENABLED and awg_private:
                awg_service.delete_peer(awg_private)
            os_config_service.generate_all_configs()

    def block(self, username, swan_id, is_admin=False):
        with accountChangeLock():
            account_id = swan_id.split('-', maxsplit=1)[0]
            accounts = self.read_accounts_and_check_access(username, swan_id, is_admin)
            accounts[swan_id]['blocked'] = True
            self.write_to_file(account_id, accounts)
            if vpnmanager.config.IPSEC_ENABLED:
                raddb_storage.block(account_id, swan_id.split('-', maxsplit=1)[1])
            if vpnmanager.config.WG_ENABLED and accounts[swan_id].get('wg-private'):
                wg_service.block_peer(accounts[swan_id]['wg-private'])
            if vpnmanager.config.AWG_ENABLED and accounts[swan_id].get('awg-private'):
                awg_service.block_peer(accounts[swan_id]['awg-private'])
            os_config_service.generate_all_configs()

    def unblock(self, username, swan_id, is_admin=False):
        with accountChangeLock():
            account_id = swan_id.split('-', maxsplit=1)[0]
            accounts = self.read_accounts_and_check_access(username, swan_id, is_admin)
            accounts[swan_id]['blocked'] = None
            self.write_to_file(account_id, accounts)
            if vpnmanager.config.IPSEC_ENABLED:
                raddb_storage.unblock(account_id, swan_id.split('-', maxsplit=1)[1])
            if vpnmanager.config.WG_ENABLED and accounts[swan_id].get('wg-private'):
                wg_service.unblock_peer(accounts[swan_id]['wg-private'])
            if vpnmanager.config.AWG_ENABLED and accounts[swan_id].get('awg-private'):
                awg_service.unblock_peer(accounts[swan_id]['awg-private'])
            os_config_service.generate_all_configs()

    def set_last_login(self, username, slug, param):
        user = self.read(username)
        account = f'{username}-{slug}'
        if account in user:
            user[account]['last-login-swan-at'] = int(param or 0)
            self.write_to_file(username, user)

    def set_last_wg_login(self, username, slug, param):
        user = self.read(username)
        user[f'{username}-{slug}']['last-login-wg-at'] = int(param or 0)
        self.write_to_file(username, user)

    def set_total_wg_transfer(self, username, slug, transfer: dict):
        user = self.read(username)
        user_key = f'{username}-{slug}'
        user[user_key]['wg-total-receive'] = transfer['rx']
        user[user_key]['wg-total-sent'] = transfer['tx']
        self.write_to_file(username, user)

    def set_last_awg_login(self, username, slug, param):
        user = self.read(username)
        user[f'{username}-{slug}']['last-login-awg-at'] = int(param or 0)
        self.write_to_file(username, user)

    def set_total_awg_transfer(self, username, slug, transfer: dict):
        user = self.read(username)
        user_key = f'{username}-{slug}'
        user[user_key]['awg-total-receive'] = transfer['rx']
        user[user_key]['awg-total-sent'] = transfer['tx']
        self.write_to_file(username, user)

    def wg_config(self, username, swan_id):
        if not vpnmanager.config.WG_ENABLED:
            raise ValueError("WG not enabled on this server")
        accounts = self.read_accounts_and_check_access(username, swan_id)
        return wg_service.get_user_config(accounts[swan_id]['wg-private'])

    def awg_config(self, username, swan_id):
        if not vpnmanager.config.AWG_ENABLED:
            raise ValueError("AWG not enabled on this server")
        with accountChangeLock():
            account_id = swan_id.split('-', maxsplit=1)[0]
            accounts = self.read_accounts_and_check_access(username, swan_id)
            account = accounts[swan_id]
            if not account.get('awg-private'):
                account['awg-private'] = awg_generate_privatekey()
                self.write_to_file(account_id, accounts)
            awg_service.create_peer(swan_id, account['awg-private'], account['offset'])
            return awg_service.get_user_config(account['awg-private'])

    def get_ip_offset(self):
        offsets = {int(z['offset']) for z in self.all_logins()}
        for number in range(1, 65500):
            if number not in offsets:
                return number
        raise ValueError("Ip offsets are over")

    @staticmethod
    def get_wg_latest_handshake(public_key=None):
        latest_handshakes_string = os.popen('wg show wg0 latest-handshakes')
        latest_handshakes = {}
        for line in latest_handshakes_string.readlines():
            publicKey, handshakeTime = line.split('\t')
            latest_handshakes[publicKey] = int(handshakeTime)

        if public_key is None:
            return latest_handshakes

        return latest_handshakes[public_key]

    @staticmethod
    def get_wg_status(public_key=None):
        now = datetime.now()
        b = timedelta(minutes=vpnmanager.config.WG_HANDSHAKE_TIME)
        statuses = {}
        for pubkey, handshake in AccountsStorage.get_wg_latest_handshake().items():
            minus = now - datetime.fromtimestamp(int(handshake))
            status = 'online' if minus < b else 'offline'
            statuses[pubkey] = status

        if public_key is None:
            return statuses

        return statuses[public_key]

    @staticmethod
    def get_wg_transfer(public_key=None) -> dict:
        transfer_string = os.popen('wg show wg0 transfer')
        transfer = {}
        for line in transfer_string.readlines():
            publicKey, rx, tx = line.split('\t')
            transfer[publicKey] = {'rx': int(rx), 'tx': int(tx)}

        if public_key is None:
            return transfer

        return transfer[public_key]

    @staticmethod
    def get_awg_latest_handshake():
        out = os.popen('awg show awg0 latest-handshakes')
        handshakes = {}
        for line in out.readlines():
            public_key, handshake_time = line.split('\t')
            handshakes[public_key] = int(handshake_time)
        return handshakes

    @staticmethod
    def get_awg_status():
        now = datetime.now()
        threshold = timedelta(minutes=vpnmanager.config.AWG_HANDSHAKE_TIME)
        return {
            pk: ('online' if now - datetime.fromtimestamp(ts) < threshold else 'offline')
            for pk, ts in AccountsStorage.get_awg_latest_handshake().items()
        }

    @staticmethod
    def get_awg_transfer():
        out = os.popen('awg show awg0 transfer')
        transfer = {}
        for line in out.readlines():
            public_key, rx, tx = line.split('\t')
            transfer[public_key] = {'rx': int(rx), 'tx': int(tx)}
        return transfer

    @staticmethod
    def fill_raddb_and_wg_from_json():
        with accountChangeLock():
            print('Start initialization stores')

            logins = list(AccountsStorage().all_logins())

            if vpnmanager.config.WG_ENABLED:
                wg_service = WGService()
                wg_service.read_file()
                wg_service.reset_all()
                for login in logins:
                    wg_service.fill(login['id'], login['wg-private'], login['offset'], login['blocked'])
                wg_service.write_file()

            if vpnmanager.config.IPSEC_ENABLED:
                raddb = CredentialsStorage()
                for login in logins:
                    username, slug = login['id'].split('-', maxsplit=1)
                    raddb.fill(username, slug, login['ike-password'], login['offset'], login['blocked'])
                raddb.export()

            if vpnmanager.config.AWG_ENABLED:
                awg_service = AWGService()
                awg_service.read_file()
                awg_service.reset_all()
                for login in logins:
                    if login.get('awg-private'):
                        awg_service.fill(login['id'], login['awg-private'], login['offset'], login['blocked'])
                awg_service.write_file()

            print(f'Recorded {len(logins)} logins')
