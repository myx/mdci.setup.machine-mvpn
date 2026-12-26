from logging import getLogger
from typing import Dict, Any

import jose
import pydantic
from jose import jwt
from jose.constants import ALGORITHMS

from swanmanager.config import JWT_SECRET, JWT_ALGO
from swanmanager.schemas.auth import AuthPayload

logger = getLogger()


class AuthFailed(Exception):
    pass


class AuthRequired(Exception):
    pass


JWT_PUBKEY = """
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsyFJSwt9OgLhklDQyQV4UWqQkkT+
mBZJr5dHW2iAOJvsPgeajc+BLgGGtVMFkpFGUkRhtCtfHvspuY3qltdgIw==
-----END PUBLIC KEY-----
"""


async def authorize(token: str) -> AuthPayload:
    try:
        payload = jwt.decode(token, JWT_PUBKEY, algorithms=[ALGORITHMS.ES256])
        return pydantic.parse_obj_as(AuthPayload, payload)
    except jose.exceptions.JWSError:
        pass
    except Exception as e:
        logger.info("ES256 failed", exc_info=e)

        pass

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
        return pydantic.parse_obj_as(AuthPayload, payload)
    except Exception as e:
        logger.critical("Auth Failed", exc_info=e)
        raise AuthFailed


def create_token(payload: Dict[str, Any]):
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)
