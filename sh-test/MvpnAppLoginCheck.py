"""The login command of the manager.

Run by MvpnAppLoginCheck.test.sh from data/vpnmanager-app, with a Python that holds the
packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Each call runs the command in its own process, on the stand-in host buildHost() made, as a
node with no portal and no web service: the portal keys file is absent, and the web and
token packages cannot be imported.
"""

import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import MvpnAppRig

hostRig = MvpnAppRig.buildHost()
os.environ["MVPN_JWKS_PATH"] = os.path.join(hostRig.rootPath, "data", "absent.json")

NODE_COMMAND = (
    "import sys\n"
    "for webName in ('fastapi', 'starlette', 'uvicorn', 'jose'):\n"
    "    sys.modules[webName] = None\n"
    "from vpnmanager.domain.os_config_service import OsConfigService\n"
    "OsConfigService._hostname = 'vpnhost'\n"
    "from vpnmanager.cli.vpnmanager import vpnmanager\n"
    "vpnmanager(sys.argv[1:])\n"
)

failCount = 0


def checkRow(rowTitle, rowHolds):
    global failCount
    print(("ok   " if rowHolds else "FAIL ") + rowTitle)
    failCount += 0 if rowHolds else 1


def runLogin(*commandWords, inputText=""):
    return subprocess.run([sys.executable, "-c", NODE_COMMAND, "login", *commandWords], input=inputText, capture_output=True, text=True)


def readFile(*pathParts):
    filePath = os.path.join(hostRig.rootPath, *pathParts)
    if not os.path.exists(filePath):
        return ""
    with open(filePath) as openFile:
        return openFile.read()


def storedLogin(ownerName, loginName):
    accountText = readFile("accounts", f"{ownerName}.account.json")
    return json.loads(accountText).get(loginName) if accountText else None


def printedPassword(runResult):
    passwordLine = re.search(r"^password: (.+)$", runResult.stdout, re.MULTILINE)
    return passwordLine.group(1) if passwordLine else None


firstRun = runLogin("bob", "phone")
firstLogin = storedLogin("bob", "bob-phone") or {}
checkRow("a node with no portal keys and no web service makes a login", firstRun.returncode == 0 and bool(firstLogin))
checkRow("it prints the password it stored, one of 24 characters at least",
         len(firstLogin.get("ike-password", "")) >= 24 and printedPassword(firstRun) == firstLogin.get("ike-password"))
checkRow("it prints the login name and both tunnel profiles",
         "login: bob-phone\n" in firstRun.stdout
         and f"PrivateKey = {firstLogin.get('wg-private')}\n" in firstRun.stdout
         and f"PrivateKey = {firstLogin.get('awg-private')}\n" in firstRun.stdout
         and "Endpoint = vpn.example.test:40127\n" in firstRun.stdout
         and "Endpoint = vpn.example.test:40128\n" in firstRun.stdout)
checkRow("the writers of the manager ran: the RADIUS users file, the wg conf and the hook hold the login",
         "bob-phone" in readFile("raddb", "users") and "#bob-phone\n" in readFile("wireguard", "wg0.conf") and readFile("state", "hook.log") != "")

secondRun = runLogin("bob", "phone")
secondLogin = storedLogin("bob", "bob-phone") or {}
checkRow("a second run gives a new password",
         secondRun.returncode == 0 and printedPassword(secondRun) == secondLogin.get("ike-password") != firstLogin.get("ike-password"))
checkRow("and keeps the keys and the number of the login",
         bool(firstLogin) and all(secondLogin.get(name) == firstLogin.get(name) for name in ("wg-private", "awg-private", "offset", "created-at")))

givenRun = runLogin("bob", "phone", "--password-stdin", inputText="given-Secret_1\n")
checkRow("a password given on the input is stored and not printed",
         givenRun.returncode == 0 and (storedLogin("bob", "bob-phone") or {}).get("ike-password") == "given-Secret_1" and "given-Secret_1" not in givenRun.stdout)
emptyRun = runLogin("bob", "phone", "--password-stdin")
checkRow("an empty password on the input is refused and changes nothing",
         emptyRun.returncode != 0 and (storedLogin("bob", "bob-phone") or {}).get("ike-password") == "given-Secret_1")

exitRun = runLogin("bob", "phone", "--exit", "vpnother")
checkRow("an exit node of the mesh is stored with the login", exitRun.returncode == 0 and (storedLogin("bob", "bob-phone") or {}).get("exit-node") == "vpnother")
keptRun = runLogin("bob", "phone")
checkRow("a reset that names no exit node keeps the stored one", keptRun.returncode == 0 and (storedLogin("bob", "bob-phone") or {}).get("exit-node") == "vpnother")
selfRun = runLogin("bob", "phone", "--exit", "vpnhost")
checkRow("the node itself can be named as the exit node, as it is when a login is made on every node",
         selfRun.returncode == 0 and (storedLogin("bob", "bob-phone") or {}).get("exit-node") == "vpnhost")

for refusedTitle, refusedWords in (("an exit node the mesh does not name", ("ann", "tab", "--exit", "vpnabsent")),
                                   ("a user name no file can hold", ("a b", "tab")),
                                   ("a device name no file can hold", ("ann", "../tab"))):
    refusedRun = runLogin(*refusedWords)
    checkRow(f"{refusedTitle} is refused and nothing is stored",
             refusedRun.returncode != 0 and "ERROR" in refusedRun.stderr and os.listdir(os.path.join(hostRig.rootPath, "accounts")) == ["bob.account.json"])

# the user a portal named for a login stays on a reset
accountPath = os.path.join(hostRig.rootPath, "accounts", "bob.account.json")
if os.path.exists(accountPath):
    accountData = json.loads(readFile("accounts", "bob.account.json"))
    accountData["bob-phone"].update({"user-id": "carol", "blocked": True, "blocked-by-admin": True})
    with open(accountPath, "w") as accountFile:
        json.dump(accountData, accountFile)
blockedRun = runLogin("bob", "phone")
blockedLogin = storedLogin("bob", "bob-phone") or {}
checkRow("a reset of a blocked login says it is blocked and leaves it blocked",
         blockedRun.returncode == 0 and "blocked" in blockedRun.stdout and blockedLogin.get("blocked") is True and "PrivateKey" not in blockedRun.stdout)
checkRow("and keeps the user the login was made for", blockedLogin.get("user-id") == "carol")

print(f"{failCount} failed")
sys.exit(failCount)
