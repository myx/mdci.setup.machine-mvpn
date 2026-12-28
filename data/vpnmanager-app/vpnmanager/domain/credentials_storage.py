import re
from collections import defaultdict
from os.path import getmtime
from typing import Set

import vpnmanager.config
from vpnmanager.domain.dhcp import get_ipv6_by_offset, get_ipv4_by_offset
from vpnmanager.schemas.swan import User
from vpnmanager.util.atomic import AtomicOpen


class CredentialsStorage:
    def __init__(self, export_path=None):
        self.export_path = export_path or getattr(vpnmanager.config, 'CREDENTIALS_EXPORT_PATH', None)
        self._last_read = 0
        self.users_map = defaultdict(defaultdict)

    def _rw(fn):
        def wrapper(self, *args, **kwargs):
            self.read_if_required()
            res = fn(self, *args, **kwargs)
            self.export()
            return res

        return wrapper

    @_rw
    def write(self, username, slug, secret, offset):
        if username not in self.users_map:
            self.users_map[username] = defaultdict()
        if slug not in self.users_map[username]:
            self.users_map[username][slug] = User(
                alias=slug,
                user=username,
                # a framed address is of IPsec alone: OpenVPN takes its addresses from the client files
                framed_ipv6_address=get_ipv6_by_offset(offset) if vpnmanager.config.IPSEC_ENABLED else None,
                framed_ip_address=get_ipv4_by_offset(offset) if vpnmanager.config.IPSEC_ENABLED else None,
            )

        self.users_map[username][slug].cleartext_password = secret

    @_rw
    def reset(self, username):
        del self.users_map[username]

    @_rw
    def reset_all(self):
        self.users_map = defaultdict(defaultdict)

    @_rw
    def delete(self, username, slug):
        del self.users_map[username][slug]

    def export(self):
        with AtomicOpen(self.export_path, 'w') as f:
            for user in self.users:
                # FreeRADIUS expands a percent sign, and a quote or a backslash ends the value: such a login is
                # written as rejected, whoever stored it
                if re.search(r'["\\%\x00-\x1f\x7f]', user.cleartext_password or ''):
                    f.write(f'{user.user}-{user.alias} Auth-Type := Reject\n')
                else:
                    f.write(user.to_string())
        # os.system('sudo service radiusd reload')

    @property
    def users(self):
        for users in self.users_map.values():
            for slug in users.values():
                yield slug

    def read_if_required(self):
        try:
            if getmtime(self.export_path) > self._last_read:
                self.read()
        except FileNotFoundError:
            self.export()
            self.read()

    def read(self):
        current_alias = None
        aliases: Set[User] = set()
        with AtomicOpen(self.export_path, 'r') as f:
            while line := f.readline():
                if line.strip() == '' or line.startswith('#'):
                    continue
                if line.startswith((' ', '\t')):
                    if not current_alias:
                        raise
                    current_alias.read_attribute(line)
                else:
                    # parse user than attr
                    login_name, rest = line.split(' ', maxsplit=1)
                    username, alias = login_name.split('-', maxsplit=1)
                    current_alias = User(user=username, alias=alias)
                    aliases.add(current_alias)
                    # a comma inside a quoted value, a password among them, parts nothing
                    for prop in re.findall(r'(?:"[^"]*"|[^,])+', rest):
                        current_alias.read_attribute(prop)
        self._last_read = getmtime(self.export_path)

        if len(aliases) == 0:
            return

        aliases = sorted(aliases, key=lambda x: str(x.framed_ipv6_address))
        usernames = set()
        for alias in aliases:
            if alias.user not in usernames:
                usernames.add(alias.user)

        aliases = set(aliases)

        self.users_map = defaultdict(defaultdict)

        for alias in aliases:
            self.users_map[alias.user][alias.alias] = alias

    @_rw
    def block(self, username, slug):
        self.users_map[username][slug].blocked = True

    @_rw
    def unblock(self, username, slug):
        self.users_map[username][slug].blocked = None

    def fill(self, username, slug, secret, offset, blocked=None):
        self.users_map[username][slug] = User(
            alias=slug,
            user=username,
            framed_ipv6_address=get_ipv6_by_offset(offset) if vpnmanager.config.IPSEC_ENABLED else None,
            framed_ip_address=get_ipv4_by_offset(offset) if vpnmanager.config.IPSEC_ENABLED else None,
        )
        self.users_map[username][slug].cleartext_password = secret
        if blocked:
            self.users_map[username][slug].blocked = True
