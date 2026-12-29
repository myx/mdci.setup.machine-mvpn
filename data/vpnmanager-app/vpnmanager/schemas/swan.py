import re
from datetime import datetime
from ipaddress import IPv6Address, IPv4Address, IPv4Network
from typing import Optional, Literal, List

from pydantic import BaseModel, validator

from vpnmanager.schemas.base import Request


# a user id and the login id made of it reach the users file, the tunnel confs and the client files
LOGIN_NAME_PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@-]*')


class SwanList(Request):
    kind: Literal["swan_list"] = "swan_list"


class SwanAccount(Request):
    """A login to write. Its slug and secret go into the RADIUS users file and the tunnel confs, a line each."""

    user_id: str
    slug: str
    secret: str
    exit_node: Optional[str]
    # what the node lets the login reach. The portal sends none of the three
    allow_lan: Optional[bool]
    allow_internet: Optional[bool]
    allow_nodes: Optional[bool]

    @validator('user_id')
    def plainUser(cls, user_id):
        if len(user_id) > 64 or not LOGIN_NAME_PATTERN.fullmatch(user_id):
            raise ValueError('user_id: letters, digits, dot, underscore, at and hyphen, 64 at most')
        return user_id

    @validator('slug')
    def plainSlug(cls, slug):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', slug):
            raise ValueError('slug: letters, digits, dot, underscore and hyphen, 64 at most')
        return slug

    @validator('secret')
    def plainSecret(cls, secret):
        if not re.fullmatch(r'[^"\'\\%\x00-\x1f\x7f-\x9f]+', secret):
            raise ValueError('secret: empty, or holds a quote, a backslash, a percent sign or a control character')
        return secret


class SwanUpdate(SwanAccount):
    kind: Literal["swan_update"] = "swan_update"


class SwanCreate(SwanAccount):
    kind: Literal["swan_create"] = "swan_create"


class SwanUnBlock(Request):
    kind: Literal["swan_unblock"] = "swan_unblock"
    id: str


class SwanBlockLogout(Request):
    kind: Literal["swan_block_logout"] = "swan_block_logout"
    id: str


class SwanDrop(Request):
    kind: Literal["swan_delete"] = "swan_delete"
    id: str


class SwanSetObserver(Request):
    kind: Literal["swan_set_observer"] = "swan_set_observer"


class SwanUnsetObserver(Request):
    kind: Literal["swan_unset_observer"] = "swan_unset_observer"


class SwanListAll(Request):
    kind: Literal["swan_list_all"] = "swan_list_all"


class SwanWgConfig(Request):
    kind: Literal["swan_wg_config"] = "swan_wg_config"
    id: str


class SwanWgConfigResponse(BaseModel):
    kind: Literal["swan_wg_config"] = "swan_wg_config"
    username: str
    config: str


class SwanAwgConfig(Request):
    kind: Literal["swan_awg_config"] = "swan_awg_config"
    id: str


class SwanAwgConfigResponse(BaseModel):
    kind: Literal["swan_awg_config"] = "swan_awg_config"
    username: str
    config: str


class SwanOvpnConfig(Request):
    kind: Literal["swan_ovpn_config"] = "swan_ovpn_config"
    id: str


class SwanOvpnConfigResponse(BaseModel):
    kind: Literal["swan_ovpn_config"] = "swan_ovpn_config"
    username: str
    config: str


class UserAlias(BaseModel):
    user_id: str
    created_by: str
    slug: str
    swan_id: str
    swan_secret: str
    exit_node: Optional[str]
    created_at: Optional[int]
    blocked_at: Optional[int]
    last_login_at: Optional[int]
    blocked: Optional[bool] = False
    is_online: bool = False
    wg_is_online: bool = False
    wg_last_login_at: Optional[int]
    wg_bytes_in: Optional[int]
    wg_bytes_out: Optional[int]
    awg_is_online: bool = False
    awg_last_login_at: Optional[int]
    awg_bytes_in: Optional[int]
    awg_bytes_out: Optional[int]
    status: str = 'Unknown'
    remote_host: Optional[str]
    bytes_in: Optional[int]
    bytes_out: Optional[int]
    packets_in: Optional[int]
    packets_out: Optional[int]


class SwanStateResponse(BaseModel):
    kind: Literal["swan_state"] = "swan_state"
    username: str
    slugs: List[UserAlias]


class User(BaseModel):
    user: str
    alias: str
    cleartext_password: Optional[str]
    framed_ipv6_address: Optional[IPv6Address]
    framed_ip_address: Optional[IPv4Address]
    framed_ip_netmask: Optional[IPv4Network] = '0.0.0.0/32'
    dns_server_ipv6_address: Optional[IPv6Address] = '2001:4860:4860::8888'
    ms_primary_dns_server: Optional[IPv4Address] = '8.8.8.8'
    ms_secondary_dns_server: Optional[IPv4Address] = '8.8.4.4'

    blocked: Optional[bool] = None
    blocked_at: Optional[datetime] = None

    def __hash__(self):
        return hash((self.user, self.alias, self.framed_ipv6_address, self.framed_ip_address))

    def read_attribute(self, line):
        line = line.strip(', \n')
        key, value = re.split('\s*:=\s*', line, maxsplit=1)
        value = value.strip('"')
        if hasattr(self, radius2python(key)):
            setattr(self, radius2python(key), value)

    def to_string(self):
        padding = ' ' * 6

        def normalize_attr_value(dt):
            if isinstance(dt, int):
                return dt
            if isinstance(dt, datetime):
                dt = dt.isoformat()

            return f'"{dt}"'

        used_props = {'user', 'alias'}

        # FreeRADIUS expands a percent sign, a quote or backslash ends the value: such a login is rejected
        unfit_password = self.cleartext_password is None or bool(re.search(r'["\\%\x00-\x1f\x7f]', self.cleartext_password))
        if unfit_password:
            used_props.add('cleartext_password')

        if not self.blocked and not unfit_password:
            header = f'{self.user}-{self.alias} Cleartext-Password := "{self.cleartext_password}"'
            used_props.add('cleartext_password')
        else:
            header = f'{self.user}-{self.alias} Auth-Type := Reject'

        props = [
            f'{padding}{python2radius(key)} := {normalize_attr_value(getattr(self, key))}'
            for key in self.__fields__ if
            key not in used_props and getattr(self, key) is not None
        ]

        return '\n'.join([header, ',\n'.join(props)]) + '\n' * 2

    class Config:
        validate_assignment = True


def python2radius(key):
    if key.startswith('_'):
        key = '#' + key[1:]
    return '-'.join(word[0].upper() + word[1:] for word in key.split('_'))


def radius2python(key):
    return key.lower().replace('-', '_').replace('#', '_')
