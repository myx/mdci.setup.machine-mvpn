from typing import List, Literal, Optional

from pydantic import BaseModel

from swanmanager.schemas.base import Request


class AuthRequest(Request):
    kind: Literal["auth"] = "auth"
    token: str


class AuthSuccess(BaseModel):
    kind: Literal["auth_success"] = "auth_success"
    username: str
    tinc_hosts: list
    awg_enabled: bool = False
    protocols: Optional[List[str]] = None


class AuthPayload(BaseModel):
    username: str
    is_admin: bool
    role: Optional[str]
    state: Optional[str]
