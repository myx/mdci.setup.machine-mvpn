import json
import os
import subprocess
import time
from datetime import datetime, timedelta
from logging import getLogger
from os import scandir
from os.path import getmtime

import vpnmanager.config
from vpnmanager.domain import openvpn_service
from vpnmanager.domain.authorization_errors import AuthFailed
from vpnmanager.domain.credentials_storage import CredentialsStorage
from vpnmanager.domain.os_config_service import OsConfigService
from vpnmanager.domain.wireguard_commands import generate_privatekey, get_publickey
from vpnmanager.domain.wireguard_service import WGService
from vpnmanager.schemas.swan import LOGIN_NAME_PATTERN
from vpnmanager.domain.awg_commands import generate_privatekey as awg_generate_privatekey, get_publickey as awg_get_publickey
from vpnmanager.domain.awg_service import AWGService
from vpnmanager.util.atomic import AtomicOpen
from vpnmanager.util.changelock import accountChangeLock

raddb_storage = CredentialsStorage()
wg_service = WGService()
awg_service = AWGService()
os_config_service = OsConfigService()
logger = getLogger()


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

    def read_owner(self, login_id):
        """The owner and the account file holding this login: an owner name may hold a hyphen."""
        name_parts = login_id.split('-')
        for part_count in range(1, len(name_parts)):
            owner_name = '-'.join(name_parts[:part_count])
            owner_accounts = self.read(owner_name)
            if login_id in owner_accounts:
                return owner_name, owner_accounts
        raise KeyError(login_id)

    def read_accounts_and_check_access(self, username, swan_id, is_admin=False) -> tuple:
        account_id, user_accounts = self.read_owner(swan_id)
        account = user_accounts[swan_id]
        if is_admin or username in [account_id, account.get('user-id'), account.get('created-by')]:
            return account_id, user_accounts
        raise AuthFailed

    def list_logins(self, username=None):
        if getmtime(self.dir_path) > self._folder_last_read:
            self._folder_last_read = getmtime(self.dir_path)
            self.all_user_logins = [x for x in self.all_logins()]
        return [{
            'user_id': x.get('user-id', x['created-by']),
            'created_by': x['created-by'],
            'slug': x['id'][len(x['created-by']) + 1:],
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
        } for x in self.all_user_logins if not username or username in (x.get('user-id'), x['created-by'])]

    def all_logins(self):
        for file in scandir(self.dir_path):
            if file.is_file() and file.name.endswith(".account.json"):
                with AtomicOpen(file.path, 'r') as account_file:
                    account = json.load(account_file)
                for login in account.values():
                    if not login.get('created-by'):
                        login['created-by'] = file.name[:-len('.account.json')]
                    yield login

    def write(self, user_id, created_by, slug, secret, exit_node, login_limits=None):
        # the token's username: `.<name>.account.json.new` is 255 bytes at most, and the root checks read it
        if len(created_by) > 237 or not LOGIN_NAME_PATTERN.fullmatch(created_by):
            raise ValueError(f"Owner name {created_by!r} cannot be served")
        with accountChangeLock():
            current_user_logins = self.read(created_by)
            key = f'{created_by}-{slug}'

            if key not in current_user_logins:
                # "mary" + "ann-phone" and "mary-ann" + "phone" are one name: the owner who has it keeps it
                try:
                    self.read_owner(key)
                except KeyError:
                    pass
                else:
                    raise ValueError(f"Login name {key} is taken")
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
                if vpnmanager.config.OVPN_ENABLED:
                    openvpn_service.check_login(key, current_user_logins[key]['offset'])
            else:
                curr_created_by = current_user_logins[key].get('created-by')
                if curr_created_by and created_by != curr_created_by:
                    raise AuthFailed

            # applied whole even when unchanged: the account file is saved first, so it shows no backend took it
            current_user_logins[key]['ike-password'] = secret
            current_user_logins[key]['user-id'] = user_id
            current_user_logins[key]['created-by'] = created_by
            current_user_logins[key]['exit-node'] = exit_node
            # a setting that was not said keeps what is stored, and one never said allows
            current_user_logins[key].update({name: value for name, value in (login_limits or {}).items() if value is not None})

            self.write_to_file(created_by, current_user_logins)

            offset = current_user_logins[key]['offset']
            backend_steps = []
            if vpnmanager.config.IPSEC_ENABLED or vpnmanager.config.OVPN_ENABLED:
                # split at the first hyphen, as the users file is read back
                backend_steps.append((raddb_storage.write, *key.split('-', maxsplit=1), secret, offset, current_user_logins[key]['blocked']))
            if vpnmanager.config.OVPN_ENABLED:
                backend_steps.append((openvpn_service.set_client, key, offset, current_user_logins[key]['blocked']))
            if vpnmanager.config.WG_ENABLED and current_user_logins[key].get('wg-private'):
                backend_steps.append((wg_service.create_peer, key, current_user_logins[key]['wg-private'], offset, current_user_logins[key]['blocked']))
            if vpnmanager.config.AWG_ENABLED and current_user_logins[key].get('awg-private'):
                backend_steps.append((awg_service.create_peer, key, current_user_logins[key]['awg-private'], offset, current_user_logins[key]['blocked']))
            backend_steps.append((os_config_service.generate_all_configs,))
            self.apply_every_backend(key, backend_steps)

    def write_to_file(self, username, account: dict):
        with AtomicOpen(self.account_filepath(username), 'w') as file:
            file.write(json.dumps(account, indent=4))
        os.utime(self.dir_path)

    def apply_every_backend(self, login_id, backend_steps):
        """Runs every step, those after a failed one too. Logs each failure, and then raises the first."""
        step_errors = []
        for step_call, *step_args in backend_steps:
            try:
                step_call(*step_args)
            except Exception as step_error:
                logger.error('%s: %s failed', login_id, step_call.__qualname__, exc_info=step_error)
                step_errors.append(step_error)
        if step_errors:
            raise step_errors[0]

    def delete(self, username, swan_id, is_admin=False):
        with accountChangeLock():
            account_id, accounts = self.read_accounts_and_check_access(username, swan_id, is_admin)
            # a block is an administrator's unless the account says otherwise, as one carried over says nothing
            if not is_admin and accounts[swan_id].get('blocked') and accounts[swan_id].get('blocked-by-admin') is not False:
                raise AuthFailed
            private = accounts[swan_id]['wg-private']
            awg_private = accounts[swan_id].get('awg-private')
            # kept, blocked, until every backend dropped it: a delete can be sent again, and a start rebuilds it rejected
            if is_admin or not accounts[swan_id].get('blocked'):
                accounts[swan_id].update({'blocked-by': username, 'blocked-by-admin': is_admin})
            accounts[swan_id]['blocked'] = True
            self.write_to_file(account_id, accounts)
            backend_steps = []
            if vpnmanager.config.IPSEC_ENABLED or vpnmanager.config.OVPN_ENABLED:
                backend_steps.append((raddb_storage.delete, *swan_id.split('-', maxsplit=1)))
            if vpnmanager.config.OVPN_ENABLED:
                backend_steps.append((openvpn_service.delete_client, swan_id))
            if vpnmanager.config.WG_ENABLED and private:
                backend_steps.append((wg_service.delete_peer, private))
            if vpnmanager.config.AWG_ENABLED and awg_private:
                backend_steps.append((awg_service.delete_peer, awg_private))
            backend_steps.append((os_config_service.generate_all_configs,))
            self.apply_every_backend(swan_id, backend_steps)
            del accounts[swan_id]
            self.write_to_file(account_id, accounts)
            # the exit rules are made from the account files; forced, as this write and the last hook run may share a time
            os_config_service.generate_all_configs(at_start=True)

    def block(self, username, swan_id, is_admin=False):
        with accountChangeLock():
            account_id, accounts = self.read_accounts_and_check_access(username, swan_id, is_admin)
            # a block that stands is taken over by an administrator alone
            if is_admin or not accounts[swan_id].get('blocked'):
                accounts[swan_id].update({'blocked-by': username, 'blocked-by-admin': is_admin})
            accounts[swan_id]['blocked'] = True
            self.write_to_file(account_id, accounts)
            backend_steps = []
            if vpnmanager.config.IPSEC_ENABLED or vpnmanager.config.OVPN_ENABLED:
                backend_steps.append((raddb_storage.block, *swan_id.split('-', maxsplit=1)))
            if vpnmanager.config.OVPN_ENABLED:
                backend_steps.append((openvpn_service.set_client, swan_id, accounts[swan_id]['offset'], True))
            if vpnmanager.config.WG_ENABLED and accounts[swan_id].get('wg-private'):
                backend_steps.append((wg_service.block_peer, accounts[swan_id]['wg-private']))
            if vpnmanager.config.AWG_ENABLED and accounts[swan_id].get('awg-private'):
                backend_steps.append((awg_service.block_peer, accounts[swan_id]['awg-private']))
            backend_steps.append((os_config_service.generate_all_configs,))
            self.apply_every_backend(swan_id, backend_steps)

    def unblock(self, username, swan_id, is_admin=False):
        with accountChangeLock():
            account_id, accounts = self.read_accounts_and_check_access(username, swan_id, is_admin)
            if not is_admin and accounts[swan_id].get('blocked') and accounts[swan_id].get('blocked-by-admin') is not False:
                raise AuthFailed
            accounts[swan_id]['blocked'] = None
            accounts[swan_id].pop('blocked-by', None)
            accounts[swan_id].pop('blocked-by-admin', None)
            self.write_to_file(account_id, accounts)
            backend_steps = []
            if vpnmanager.config.IPSEC_ENABLED or vpnmanager.config.OVPN_ENABLED:
                # the saved secret first: a change of it may have failed on RADIUS
                backend_steps.append((raddb_storage.write, *swan_id.split('-', maxsplit=1), accounts[swan_id].get('ike-password'), accounts[swan_id]['offset']))
                backend_steps.append((raddb_storage.unblock, *swan_id.split('-', maxsplit=1)))
            if vpnmanager.config.OVPN_ENABLED:
                backend_steps.append((openvpn_service.set_client, swan_id, accounts[swan_id]['offset'], None))
            if vpnmanager.config.WG_ENABLED and accounts[swan_id].get('wg-private'):
                backend_steps.append((wg_service.unblock_peer, accounts[swan_id]['wg-private']))
            if vpnmanager.config.AWG_ENABLED and accounts[swan_id].get('awg-private'):
                backend_steps.append((awg_service.unblock_peer, accounts[swan_id]['awg-private']))
            backend_steps.append((os_config_service.generate_all_configs,))
            self.apply_every_backend(swan_id, backend_steps)

    def record_login(self, login_id, fields: dict):
        """Writes what a cron command measured on one login, under the change lock. A login that is gone is left alone."""
        with accountChangeLock():
            try:
                owner_name, owner_accounts = self.read_owner(login_id)
            except KeyError:
                return
            owner_accounts[login_id].update(fields)
            self.write_to_file(owner_name, owner_accounts)

    def set_last_ipsec_login(self, username, slug, param):
        self.record_login(f'{username}-{slug}', {'last-login-swan-at': int(param or 0)})

    def set_last_wg_login(self, username, slug, param):
        self.record_login(f'{username}-{slug}', {'last-login-wg-at': int(param or 0)})

    def set_total_wg_transfer(self, username, slug, transfer: dict):
        self.record_login(f'{username}-{slug}', {'wg-total-receive': transfer['rx'], 'wg-total-sent': transfer['tx']})

    def set_last_awg_login(self, username, slug, param):
        self.record_login(f'{username}-{slug}', {'last-login-awg-at': int(param or 0)})

    def set_total_awg_transfer(self, username, slug, transfer: dict):
        self.record_login(f'{username}-{slug}', {'awg-total-receive': transfer['rx'], 'awg-total-sent': transfer['tx']})

    def wg_config(self, username, swan_id):
        if not vpnmanager.config.WG_ENABLED:
            raise ValueError("WG not enabled on this server")
        _, accounts = self.read_accounts_and_check_access(username, swan_id)
        return wg_service.get_user_config(accounts[swan_id]['wg-private'])

    def awg_config(self, username, swan_id):
        if not vpnmanager.config.AWG_ENABLED:
            raise ValueError("AWG not enabled on this server")
        with accountChangeLock():
            account_id, accounts = self.read_accounts_and_check_access(username, swan_id)
            account = accounts[swan_id]
            if not account.get('awg-private'):
                account['awg-private'] = awg_generate_privatekey()
                self.write_to_file(account_id, accounts)
            awg_service.create_peer(swan_id, account['awg-private'], account['offset'], account['blocked'])
            return awg_service.get_user_config(account['awg-private'])

    def ovpn_config(self, username, swan_id):
        if not vpnmanager.config.OVPN_ENABLED:
            raise ValueError("OpenVPN not enabled on this server")
        self.read_accounts_and_check_access(username, swan_id)
        return openvpn_service.client_profile()

    def get_ip_offset(self):
        offsets = {int(z['offset']) for z in self.all_logins()}
        # an address past its pool fails every later apply. A tunnel pool ends with its server and broadcast
        # an IPv6 address is (offset << 32) + 1 into its pool: see dhcp
        top_offset = 65499
        if vpnmanager.config.WG_ENABLED:
            top_offset = min(top_offset, vpnmanager.config.WG_VPN_POOL_IPV4.num_addresses - 3,
                             (vpnmanager.config.WG_VPN_POOL_IPV6.num_addresses - 2) >> 32)
        if vpnmanager.config.AWG_ENABLED:
            top_offset = min(top_offset, vpnmanager.config.AWG_VPN_POOL_IPV4.num_addresses - 3,
                             (vpnmanager.config.AWG_VPN_POOL_IPV6.num_addresses - 2) >> 32)
        if vpnmanager.config.IPSEC_ENABLED:
            top_offset = min(top_offset, vpnmanager.config.SWAN_VPN_POOL_IPV4.num_addresses - 2,
                             (vpnmanager.config.SWAN_VPN_POOL_IPV6.num_addresses - 2) >> 32)
        for number in range(1, top_offset + 1):
            if number not in offsets:
                return number
        raise ValueError("The address pools are full: no new login can be made")

    @staticmethod
    def get_wg_latest_handshake(public_key=None):
        latest_handshakes_string = subprocess.check_output(['wg', 'show', 'wg0', 'latest-handshakes'], text=True)
        latest_handshakes = {}
        for line in latest_handshakes_string.splitlines():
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
        transfer_string = subprocess.check_output(['wg', 'show', 'wg0', 'transfer'], text=True)
        transfer = {}
        for line in transfer_string.splitlines():
            publicKey, rx, tx = line.split('\t')
            transfer[publicKey] = {'rx': int(rx), 'tx': int(tx)}

        if public_key is None:
            return transfer

        return transfer[public_key]

    @staticmethod
    def get_awg_latest_handshake():
        out = subprocess.check_output(['awg', 'show', 'awg0', 'latest-handshakes'], text=True)
        handshakes = {}
        for line in out.splitlines():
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
        out = subprocess.check_output(['awg', 'show', 'awg0', 'transfer'], text=True)
        transfer = {}
        for line in out.splitlines():
            public_key, rx, tx = line.split('\t')
            transfer[public_key] = {'rx': int(rx), 'tx': int(tx)}
        return transfer

    @staticmethod
    def fill_stores_from_accounts():
        with accountChangeLock():
            print('Start initialization stores')

            logins = []
            for login in AccountsStorage().all_logins():
                if LOGIN_NAME_PATTERN.fullmatch(login['id']):
                    logins.append(login)
                else:
                    print(f"Login name {login['id']!r} may not reach a conf: left out")

            if vpnmanager.config.WG_ENABLED:
                wg_service = WGService()
                wg_service.read_file()
                wg_service.reset_all()
                for login in logins:
                    if login.get('wg-private'):
                        wg_service.fill(login['id'], login['wg-private'], login['offset'], login['blocked'])
                wg_service.write_file()

            if vpnmanager.config.OVPN_ENABLED:
                for login in logins:
                    openvpn_service.set_client(login['id'], login['offset'], login['blocked'])
                openvpn_service.prune_clients({login['id'] for login in logins})

            if vpnmanager.config.IPSEC_ENABLED or vpnmanager.config.OVPN_ENABLED:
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
