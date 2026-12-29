"""The start of the service: no work at import of api.py, the rebuild runs at the start,
and the accepted origins are a setting.

Run by MvpnAppStartCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made.
"""

import asyncio
import os
import shlex
import subprocess
import sys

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


import vpnmanager.config
from vpnmanager.domain.accounts_storage import AccountsStorage

accountStore = AccountsStorage()
accountStore.write("bob", "alice", "phone", "secret-1", "vpnhost")
statePath = os.path.join(hostRig.rootPath, "state")
for fileName in ("hook.log", "wg-calls.log", "awg-calls.log"):
    if os.path.exists(os.path.join(statePath, fileName)):
        os.remove(os.path.join(statePath, fileName))
lastGeneratedPath = os.path.join(hostRig.rootPath, "data", "last-generated.txt")
if os.path.exists(lastGeneratedPath):
    os.remove(lastGeneratedPath)
usersPath = os.path.join(hostRig.rootPath, "raddb", "users")
open(usersPath, "w").write("")

import vpnmanager.api.api as apiModule

checkRow("importing api.py writes no host file and runs no hook",
         open(usersPath).read() == "" and not os.path.exists(os.path.join(statePath, "hook.log"))
         and not os.path.exists(os.path.join(statePath, "wg-calls.log")))
checkRow("api.py holds its rebuild handlers in the app startup list",
         len(apiModule.app.router.on_startup) >= 1)
for startupHandler in apiModule.app.router.on_startup:
    startupResult = startupHandler()
    if asyncio.iscoroutine(startupResult):
        asyncio.new_event_loop().run_until_complete(startupResult)
checkRow("the startup handlers rebuild the RADIUS users file and the wg conf from the account files",
         'alice-phone Cleartext-Password := "secret-1"' in open(usersPath).read()
         and "wg-public-wg-private-1" in open(os.path.join(hostRig.rootPath, "wireguard", "wg0.conf")).read())
checkRow("the startup handlers run the host hook", os.path.exists(os.path.join(statePath, "hook.log")))

from starlette.middleware.cors import CORSMiddleware
corsOptions = [middleware for middleware in apiModule.app.user_middleware if middleware.cls is CORSMiddleware]
checkRow("the CORS middleware takes its origins from the origin setting",
         len(corsOptions) == 1 and corsOptions[0].options.get("allow_origins") == vpnmanager.config.CORS_ORIGINS)

os.environ["MVPN_CORS_ORIGINS"] = "https://portal.example.test, https://other.example.test"
import importlib
importlib.reload(vpnmanager.config)
checkRow("the origin setting is a comma list with spaces trimmed",
         vpnmanager.config.CORS_ORIGINS == ["https://portal.example.test", "https://other.example.test"])

childEnv = {name: value for name, value in os.environ.items() if name != "MVPN_CORS_ORIGINS"}
start = subprocess.run([sys.executable, "-c", "import vpnmanager.config"], env=childEnv, capture_output=True, text=True)
checkRow("a start with no origin setting stops and names it",
         start.returncode != 0 and "MVPN_CORS_ORIGINS" in start.stderr)

def startWith(listPath, hostName):
    """The startup of a server of this name with this mesh list, and how often it ran the hook."""
    for fileName in (os.path.join(statePath, "hook.log"), lastGeneratedPath):
        if os.path.exists(fileName):
            os.remove(fileName)
    childEnv = dict(os.environ, MVPN_SWAN_CLUSTER_CONFIG_PATH=listPath, MVPN_CORS_ORIGINS="https://portal.example.test")
    start = subprocess.run([sys.executable, "-c", "from vpnmanager.domain.os_config_service import OsConfigService\n"
                            f"OsConfigService._hostname = {hostName!r}\n"
                            "import vpnmanager.api.api as apiModule\n"
                            "for startupHandler in apiModule.app.router.on_startup: startupHandler()\n"
                            "assert apiModule.os_config_service.get_tinc_hosts() == []"], env=childEnv, capture_output=True, text=True)
    return start.returncode == 0 and os.path.exists(os.path.join(statePath, "hook.log"))


checkRow("a server with no mesh list starts, names no mesh host and runs the host hook",
         startWith(os.path.join(hostRig.rootPath, "data", "no-mesh-list.conf"), "vpnhost"))
checkRow("a start runs the hook again though nothing changed: a reboot empties the exit tables",
         os.path.exists(lastGeneratedPath) and (os.remove(os.path.join(statePath, "hook.log")) or True)
         and subprocess.run([sys.executable, "-c", "import vpnmanager.api.api as apiModule\n"
                             "for startupHandler in apiModule.app.router.on_startup: startupHandler()"],
                            env=dict(os.environ, MVPN_CORS_ORIGINS="https://portal.example.test"), capture_output=True).returncode == 0
         and os.path.exists(os.path.join(statePath, "hook.log")))
for fileName in (os.path.join(statePath, "hook.log"), lastGeneratedPath):
    if os.path.exists(fileName):
        os.remove(fileName)
retry = subprocess.run([sys.executable, "-c", "from vpnmanager import config\n"
                        "from vpnmanager.domain.os_config_service import OsConfigService\n"
                        "service, hook = OsConfigService(), config.OS_CONFIGS_HOOK_COMMAND\n"
                        "config.OS_CONFIGS_HOOK_COMMAND = 'false'\n"
                        "try:\n    service.generate_all_configs()\nexcept Exception:\n    pass\n"
                        "config.OS_CONFIGS_HOOK_COMMAND = hook\n"
                        "service.generate_all_configs()"], env=dict(os.environ, MVPN_CORS_ORIGINS="https://portal.example.test"), capture_output=True)
checkRow("a hook that failed is run again at the next change check",
         retry.returncode == 0 and os.path.exists(os.path.join(statePath, "hook.log")))
wireguardList = os.path.join(hostRig.rootPath, "data", "no-tinc.conf")
open(wireguardList, "w").write("{\"mesh\": {\"name\": \"one\"}}")
checkRow("a server whose mesh list holds no tinc part does the same", startWith(wireguardList, "vpnhost"))

# a hook that takes the change lock without waiting: it succeeds where the caller left the lock free
lockProbe = [sys.executable, "-c", "import fcntl, os ; fcntl.flock(open(os.environ['MVPN_LOCK_FILE_PATH'], 'a'), fcntl.LOCK_EX | fcntl.LOCK_NB)"]
vpnmanager.config.OS_CONFIGS_HOOK_COMMAND = "! " + " ".join(shlex.quote(word) for word in lockProbe) + " 2> /dev/null"
try:
    apiModule.rebuildHostFiles()
    lockHeld = True
except subprocess.CalledProcessError:
    lockHeld = False
checkRow("the start holds the change lock while the hook writes the tunnel confs", lockHeld)

from starlette.websockets import WebSocketDisconnect, WebSocketState
from vpnmanager.schemas.auth import AuthPayload


class SocketStandIn:
    """One socket of the portal: it sends an auth message a name, then lets two rounds of pushes pass and leaves."""

    def __init__(self, userNames):
        self.application_state = self.client_state = WebSocketState.CONNECTED
        self.userNames, self.sentAnswers, self.heldSleeps, self.roundAnswers = list(userNames), [], [], []

    async def accept(self):
        pass

    async def receive_json(self):
        if self.userNames:
            return {"kind": "auth", "token": self.userNames.pop(0)}
        for _ in range(2):
            await self.settle()
            sentCount = len(self.sentAnswers)
            await self.passRound()
            self.roundAnswers.append([answer["username"] for answer in self.sentAnswers[sentCount:]])
        self.client_state = WebSocketState.DISCONNECTED
        raise WebSocketDisconnect()

    async def passRound(self):
        heldSleeps, self.heldSleeps = self.heldSleeps, []
        for heldSleep in heldSleeps:
            if not heldSleep.done():
                heldSleep.set_result(None)
        await self.settle()

    async def settle(self):
        for _ in range(20):
            await asyncio.sleep(0)

    async def send_json(self, answer):
        self.sentAnswers.append(answer)


async def tokenUser(token):
    return AuthPayload(username=token, is_admin=False, role=None, state=None)


async def serveSocket(socketStandIn):
    async def heldSleep(seconds):
        socketStandIn.heldSleeps.append(asyncio.get_running_loop().create_future())
        await socketStandIn.heldSleeps[-1]

    apiModule.sleep = heldSleep
    await apiModule.websocket_endpoint(socketStandIn)
    sentCount = len(socketStandIn.sentAnswers)
    await socketStandIn.passRound()
    return len(socketStandIn.sentAnswers) - sentCount


apiModule.authorize = tokenUser
socketStandIn = SocketStandIn(["alice", "alice", "alice"])
pushesAfterLeave = asyncio.new_event_loop().run_until_complete(serveSocket(socketStandIn))
checkRow("repeated auth messages on one socket keep one push loop", socketStandIn.roundAnswers == [["alice"], ["alice"]])
checkRow("a socket that left is pushed nothing more", pushesAfterLeave == 0)
socketStandIn = SocketStandIn(["alice", "bob"])
asyncio.new_event_loop().run_until_complete(serveSocket(socketStandIn))
checkRow("a second sign-in on one socket moves the pushes to that user", socketStandIn.roundAnswers == [["bob"], ["bob"]])

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
