from typing import Literal, Optional

from pydantic import BaseModel

from vpnmanager.schemas.base import Request


class AuthRequest(Request):
    kind: Literal["auth"] = "auth"
    token: str


class AuthSuccess(BaseModel):
    kind: Literal["auth_success"] = "auth_success"
    username: str
    tinc_hosts: list
    ipsec_enabled: bool = False
    wg_enabled: bool = False
    awg_enabled: bool = False
    ovpn_enabled: bool = False


class AuthPayload(BaseModel):
    username: str
    is_admin: bool
    role: Optional[str]
    state: Optional[str]
