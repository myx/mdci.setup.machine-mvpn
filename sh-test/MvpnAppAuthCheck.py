"""The portal keys come from a file the instance gives, and no key stands in the code.

Run by MvpnAppAuthCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made: its JWKS file holds one ES256
key, and its private half signs the tokens the check offers.
"""

import asyncio
import base64
import importlib
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import MvpnAppRig

hostRig = MvpnAppRig.buildHost()
checkOut = sys.stdout
sys.stdout = open(os.devnull, "w")

failCount = 0


def checkRow(rowTitle, rowHolds):
    global failCount
    print(("ok   " if rowHolds else "FAIL ") + rowTitle, file=checkOut)
    failCount += 0 if rowHolds else 1


from ecdsa import SigningKey, NIST256p
from jose import jwt

from vpnmanager.domain.authorization_provider import authorize

PAYLOAD = {"username": "alice", "is_admin": False, "role": "manager", "state": None}


def tokenFrom(signingKey, kid=None):
    headers = {"kid": kid} if kid else None
    return jwt.encode(PAYLOAD, signingKey.to_pem(), algorithm="ES256", headers=headers)


def authorizeToken(token):
    """The payload the manager accepts, or the name of what refused it."""
    try:
        return asyncio.new_event_loop().run_until_complete(authorize(token))
    except Exception as refusal:
        return type(refusal).__name__


instanceKey = SigningKey.from_string(bytes.fromhex(MvpnAppRig.INSTANCE_PRIVATE_HEX), curve=NIST256p)
answer = authorizeToken(tokenFrom(instanceKey, MvpnAppRig.INSTANCE_KID))
checkRow("a token signed by a key in the instance file is accepted with its payload",
         getattr(answer, "username", None) == "alice" and answer.role == "manager")
otherKey = SigningKey.from_string(bytes.fromhex("02" * 32), curve=NIST256p)
checkRow("a token signed by a key outside the instance file is refused",
         authorizeToken(tokenFrom(otherKey, "other-kid")) == "AuthFailed")
checkRow("a token whose kid names no key in the instance file is refused",
         authorizeToken(tokenFrom(instanceKey, "absent-kid")) == "AuthFailed")
checkRow("a token with no kid in its header is refused",
         authorizeToken(tokenFrom(instanceKey)) == "AuthFailed")
checkRow("a token signed with a shared secret is refused",
         authorizeToken(jwt.encode(PAYLOAD, "some-shared-secret", algorithm="HS256")) == "AuthFailed")

with open("vpnmanager/domain/authorization_provider.py") as providerFile:
    providerText = providerFile.read()
checkRow("the code holds no public key and no shared secret",
         "BEGIN PUBLIC KEY" not in providerText and "JWT_SECRET" not in providerText
         and "HS256" not in providerText and "create_token" not in providerText)

childEnv = {key: value for key, value in os.environ.items() if key != "MVPN_JWKS_PATH"}
start = subprocess.run([sys.executable, "-c", "import vpnmanager.domain.authorization_provider"],
                       env=childEnv, capture_output=True, text=True)
checkRow("a start with no instance key file setting stops and names the setting",
         start.returncode != 0 and "MVPN_JWKS_PATH" in start.stderr)
childEnv["MVPN_JWKS_PATH"] = os.path.join(hostRig.rootPath, "data", "absent.json")
start = subprocess.run([sys.executable, "-c", "import vpnmanager.domain.authorization_provider"],
                       env=childEnv, capture_output=True, text=True)
checkRow("a start whose instance key file is missing stops and names the file",
         start.returncode != 0 and "absent.json" in start.stderr)
for brokenName, brokenText, brokenWord in (
        ("empty-set.json", '{"keys": []}', "holds no key"),
        ("not-json.json", "not a key set", "is not a key set"),
        ("no-kid.json", '{"keys": [{"kty": "EC"}]}', "is not a key set"),
        ("a-list.json", "[]", "is not a key set")):
    childEnv["MVPN_JWKS_PATH"] = os.path.join(hostRig.rootPath, "data", brokenName)
    with open(childEnv["MVPN_JWKS_PATH"], "w") as brokenFile:
        brokenFile.write(brokenText)
    start = subprocess.run([sys.executable, "-c", "import vpnmanager.domain.authorization_provider"],
                           env=childEnv, capture_output=True, text=True)
    checkRow("a start whose instance key file " + brokenWord + " stops and says so, with no trace: " + brokenName,
             start.returncode != 0 and brokenName in start.stderr and brokenWord in start.stderr
             and "Traceback" not in start.stderr)

# a machine account: its own key pair, the public half in the instance file under the account's name
machineName = "mdci@vpnrig"
machineKey = SigningKey.from_string(bytes.fromhex("03" * 32), curve=NIST256p)
machinePoint = machineKey.get_verifying_key().to_string()
jwksPath = os.environ["MVPN_JWKS_PATH"]
with open(jwksPath) as jwksFile:
    jwksDoc = json.load(jwksFile)
jwksDoc["keys"].append({
    "kty": "EC", "crv": "P-256", "kid": machineName, "use": "sig", "alg": "ES256", "mvpn_account": machineName,
    "x": base64.urlsafe_b64encode(machinePoint[:32]).rstrip(b"=").decode(),
    "y": base64.urlsafe_b64encode(machinePoint[32:]).rstrip(b"=").decode(),
})
with open(jwksPath, "w") as jwksFile:
    json.dump(jwksDoc, jwksFile)
# the keys are read at the start of the service
authorize = importlib.reload(sys.modules["vpnmanager.domain.authorization_provider"]).authorize

machineClaims = {"username": machineName, "is_admin": False, "role": "manager", "exp": int(time.time()) + 300}


def machineToken(claims):
    return jwt.encode(claims, machineKey.to_pem(), algorithm="ES256", headers={"kid": machineName})


answer = authorizeToken(machineToken(machineClaims))
checkRow("a token of a machine account, signed by its own key in the instance file, is accepted",
         getattr(answer, "username", None) == machineName and answer.role == "manager" and answer.is_admin is False)
checkRow("the portal's token is still accepted beside it",
         getattr(authorizeToken(tokenFrom(instanceKey, MvpnAppRig.INSTANCE_KID)), "username", None) == "alice")
for refusedName, refusedClaims in (
        ("another account's name", {**machineClaims, "username": "alice"}),
        ("the administrator right", {**machineClaims, "is_admin": True}),
        ("no end of its life", {name: value for name, value in machineClaims.items() if name != "exp"}),
        ("an end of its life gone by", {**machineClaims, "exp": int(time.time()) - 60})):
    checkRow("a machine account's token with " + refusedName + " is refused",
             authorizeToken(machineToken(refusedClaims)) == "AuthFailed")

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
