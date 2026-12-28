"""A switch for each backend, with no default.

Run by MvpnAppSwitchCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made: the account folder, the RADIUS
users file, the two tunnel confs, the wg and awg stand-ins, the sudo stand-in and the
strongSwan session stand-in.
"""

import asyncio
import importlib
import os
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


SWITCH_NAMES = ("MVPN_IPSEC_ENABLED", "MVPN_WG_ENABLED", "MVPN_AWG_ENABLED", "MVPN_OPENVPN_ENABLED")


def configStart(switchValues):
    """The start of the service in a child process with these switches, as the finished process."""
    childEnv = dict(os.environ)
    for switchName in SWITCH_NAMES:
        childEnv.pop(switchName, None)
    childEnv.update(switchValues)
    return subprocess.run([sys.executable, "-c", "import vpnmanager.config"], env=childEnv, capture_output=True, text=True)


def settingsWith(switchValues):
    os.environ.update(switchValues)
    import vpnmanager.config
    return importlib.reload(vpnmanager.config)


def confText(folderName, confName):
    return open(os.path.join(hostRig.rootPath, folderName, confName)).read()


for switchName in SWITCH_NAMES:
    start = configStart({name: "true" for name in SWITCH_NAMES if name != switchName})
    checkRow("a server that does not say " + switchName + " stops at start and names it",
             start.returncode != 0 and switchName in start.stderr)
    start = configStart({**{name: "false" for name in SWITCH_NAMES}, switchName: "yes"})
    checkRow("a server that says " + switchName + " yes stops at start and names it",
             start.returncode != 0 and switchName in start.stderr)
checkRow("a server that says every switch false starts",
         configStart({name: "false" for name in SWITCH_NAMES}).returncode == 0)

settings = settingsWith({"MVPN_IPSEC_ENABLED": "true", "MVPN_WG_ENABLED": "false", "MVPN_AWG_ENABLED": "true",
                         "MVPN_OPENVPN_ENABLED": "false", "MVPN_PROTOCOLS": "openvpn wireguard"})
checkRow("the four flags follow the four switches, and MVPN_PROTOCOLS changes none of them",
         (settings.IPSEC_ENABLED, settings.WG_ENABLED, settings.AWG_ENABLED, settings.OVPN_ENABLED)
         == (True, False, True, False))

from vpnmanager.domain.accounts_storage import AccountsStorage
from vpnmanager.domain.swan_operations import handle_swan_operations
from vpnmanager.schemas.auth import AuthPayload
from vpnmanager.schemas.swan import SwanList, SwanWgConfig, SwanAwgConfig

accountStore = AccountsStorage()

hostRig.forgetToolCalls()
settingsWith({"MVPN_IPSEC_ENABLED": "true", "MVPN_WG_ENABLED": "false", "MVPN_AWG_ENABLED": "false",
              "MVPN_OPENVPN_ENABLED": "false"})
wgBefore = confText("wireguard", "wg0.conf")
awgBefore = confText("amnezia", "awg0.conf")
accountStore.write("bob", "alice", "first", "secret-1", "vpnhost")
firstLogin = accountStore.read("alice")["alice-first"]
checkRow("with WireGuard off a new login holds no wg key, the wg conf stays as it was and no wg tool is called",
         firstLogin["wg-private"] is None and confText("wireguard", "wg0.conf") == wgBefore
         and hostRig.toolCalls("wg") == [])
checkRow("with AmneziaWG off a new login holds no awg key, the awg conf stays as it was and no awg tool is called",
         firstLogin["awg-private"] is None and confText("amnezia", "awg0.conf") == awgBefore
         and hostRig.toolCalls("awg") == [])
listed = accountStore.list_logins("alice")
checkRow("with WireGuard and AmneziaWG off a list names no public key of either and calls neither tool",
         listed[0]["wg_public"] is None and listed[0]["awg_public"] is None
         and hostRig.toolCalls("wg") == [] and hostRig.toolCalls("awg") == [])


def refusalOf(request):
    """The name of what refused the request, or the answer it gave."""
    try:
        return asyncio.new_event_loop().run_until_complete(
            handle_swan_operations(AuthPayload(username="alice", is_admin=False, role="manager", state=None),
                                   request.kind, request))
    except Exception as refusal:
        return type(refusal).__name__


checkRow("with WireGuard off a wg profile request is refused as a bad request",
         refusalOf(SwanWgConfig(kind="swan_wg_config", id="alice-first")) == "ValueError")
checkRow("with AmneziaWG off an awg profile request is refused as a bad request",
         refusalOf(SwanAwgConfig(kind="swan_awg_config", id="alice-first")) == "ValueError")


class FakeWebsocket:
    """One websocket connection fed these messages, which records what was sent."""

    def __init__(self, messages):
        self.messages = list(messages)
        self.sent = []
        from starlette.websockets import WebSocketState
        self.application_state = WebSocketState.CONNECTED
        self.client_state = WebSocketState.CONNECTED

    async def accept(self):
        pass

    async def receive_json(self):
        if not self.messages:
            from starlette.websockets import WebSocketDisconnect
            raise WebSocketDisconnect()
        return self.messages.pop(0)

    async def send_json(self, payload):
        self.sent.append(payload)


async def acceptedUser(token):
    return AuthPayload(username="alice", is_admin=False, role="manager", state=None)


import vpnmanager.api.api as apiModule
apiModule.authorize = acceptedUser
socket = FakeWebsocket([
    {"kind": "auth", "token": "any-token"},
    {"kind": "swan_wg_config", "id": "alice-first"},
    {"kind": "swan_awg_config", "id": "alice-first"},
])
asyncio.run(apiModule.websocket_endpoint(socket))
checkRow("over the websocket a request for a backend that is off answers bad_request",
         len(socket.sent) == 3 and socket.sent[0]["kind"] == "auth_success"
         and [answer["code"] if answer["kind"] == "exception" else None for answer in socket.sent[1:]]
         == ["bad_request", "bad_request"])

settingsWith({"MVPN_IPSEC_ENABLED": "false", "MVPN_WG_ENABLED": "true", "MVPN_AWG_ENABLED": "false",
              "MVPN_OPENVPN_ENABLED": "false"})
hostRig.forgetToolCalls()
usersPath = os.path.join(hostRig.rootPath, "raddb", "users")
usersBefore = open(usersPath).read()
accountStore.write("bob", "alice", "second", "secret-2", "vpnhost")
checkRow("with IKE off a new login adds no RADIUS user and the users file stays as it was",
         open(usersPath).read() == usersBefore)
hostRig.saCallCount = 0
answer = asyncio.new_event_loop().run_until_complete(
    handle_swan_operations(AuthPayload(username="alice", is_admin=False, role="manager", state=None),
                           "swan_list", SwanList(kind="swan_list")))
checkRow("with IKE off a list makes no strongSwan session call and still answers the state",
         answer.kind == "swan_state" and hostRig.saCallCount == 0)

settingsWith({"MVPN_IPSEC_ENABLED": "false", "MVPN_WG_ENABLED": "false", "MVPN_AWG_ENABLED": "false",
              "MVPN_OPENVPN_ENABLED": "false"})
hostRig.forgetToolCalls()
usersBefore = open(usersPath).read()
wgBefore = confText("wireguard", "wg0.conf")
awgBefore = confText("amnezia", "awg0.conf")
AccountsStorage.fill_stores_from_accounts()
checkRow("a rebuild with every backend off reads and writes no host file and calls no tool",
         open(usersPath).read() == usersBefore and confText("wireguard", "wg0.conf") == wgBefore
         and confText("amnezia", "awg0.conf") == awgBefore
         and hostRig.toolCalls("wg") == [] and hostRig.toolCalls("awg") == [])


def freshService(switchValues, serviceCode):
    """The code run in a child process of its own, which holds no pool or path of a backend that is off."""
    childEnv = dict(os.environ)
    childEnv.update(dict(zip(SWITCH_NAMES, switchValues)))
    return subprocess.run([sys.executable, "-c", "from vpnmanager.domain.os_config_service import OsConfigService\n"
                           "OsConfigService._hostname = 'vpnhost'\n"
                           "from vpnmanager.domain.accounts_storage import AccountsStorage\n" + serviceCode],
                          env=childEnv, capture_output=True, text=True)


def ruleKinds(loginId):
    with open(os.path.join(hostRig.rootPath, "data", "ip4-rules.txt")) as rulesFile:
        return [line.split()[-1] for line in rulesFile if " " + loginId + " " in line]


start = freshService(("true", "false", "false", "false"), "AccountsStorage().write('bob', 'alice', 'ikeexit', 's', 'vpnother')")
checkRow("with IKE alone on, a login with an exit node is written, with the IKE rule alone",
         start.returncode == 0 and ruleKinds("alice-ikeexit") == ["ipsec"])
start = freshService(("false", "true", "false", "false"), "AccountsStorage().write('bob', 'alice', 'wgexit', 's', 'vpnother')")
checkRow("with WireGuard alone on, a login with an exit node is written, with the wg rule alone",
         start.returncode == 0 and ruleKinds("alice-wgexit") == ["wg"])

# alice-first and alice-ikeexit were written with WireGuard off, so they hold no wg key
start = freshService(("false", "true", "false", "false"), "AccountsStorage.fill_stores_from_accounts()")
checkRow("WireGuard turned on over logins with no wg key, the start rebuild runs and adds no peer for them",
         start.returncode == 0 and "None" not in confText("wireguard", "wg0.conf")
         and "#alice-wgexit" in confText("wireguard", "wg0.conf"))
start = freshService(("false", "true", "false", "false"), "AccountsStorage().write('bob', 'alice', 'first', 'secret-9', 'vpnhost')")
checkRow("a login with no wg key is still changed once WireGuard is on", start.returncode == 0)

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
