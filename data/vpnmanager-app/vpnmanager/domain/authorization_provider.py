import json
from logging import getLogger

import jose
import pydantic
from jose import jwt, jwk
from jose.constants import ALGORITHMS

import vpnmanager.config
from vpnmanager.domain.authorization_errors import AuthFailed, AuthRequired
from vpnmanager.schemas.auth import AuthPayload

logger = getLogger()


jwksPath = vpnmanager.config.JWKS_PATH
try:
    with open(jwksPath) as jwksFile:
        # a key that names an account is that machine account's own, and signs for nobody else
        keysById = {keyDoc["kid"]: (jwk.construct(keyDoc, algorithm=ALGORITHMS.ES256), keyDoc.get("mvpn_account"))
                    for keyDoc in json.load(jwksFile).get("keys", [])}
except OSError as readError:
    raise SystemExit(f"ERROR: cannot read the portal keys file {jwksPath}: {readError}")
except (ValueError, KeyError, TypeError, AttributeError, jose.exceptions.JOSEError) as formError:
    raise SystemExit(f"ERROR: the portal keys file {jwksPath} is not a key set: {formError!r}")
if not keysById:
    raise SystemExit(f"ERROR: the portal keys file {jwksPath} holds no key, so no token could be accepted")


async def authorize(token: str) -> AuthPayload:
    """The token's payload, checked against the instance key its kid names."""
    try:
        keyId = jwt.get_unverified_header(token)["kid"]
    except (jose.exceptions.JWSError, KeyError):
        raise AuthFailed
    if keyId not in keysById:
        raise AuthFailed
    tokenKey, machineName = keysById[keyId]
    try:
        tokenClaims = jwt.decode(token, tokenKey, algorithms=[ALGORITHMS.ES256])
        tokenPayload = pydantic.parse_obj_as(AuthPayload, tokenClaims)
    except Exception as tokenError:
        logger.info("token refused", exc_info=tokenError)
        raise AuthFailed
    # a machine account takes its own name, no administrator right, and a token that ends
    if machineName is not None and (tokenClaims.get("username") != machineName or tokenClaims.get("is_admin") is not False or "exp" not in tokenClaims):
        logger.info("token of the machine account %s refused", machineName)
        raise AuthFailed
    return tokenPayload
