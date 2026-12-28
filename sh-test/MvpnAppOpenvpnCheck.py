"""The OpenVPN backend: per-account client files, disconnect, the profile request and its settings."""

import asyncio
import io
import os
import socket
import subprocess
import sys
import threading

import MvpnAppRig

checkOut = sys.stdout
failCount = 0


def checkRow(rowTitle, rowHolds):
    global failCount
    print(("ok   " if rowHolds else "FAIL ") + rowTitle, file=checkOut)
    failCount += 0 if rowHolds else 1


def resultOf(action):
    """What the action gave, or the name of what it raised."""
    try:
        return action()
    except BaseException as error:
        return type(error).__name__


def fileText(*pathParts):
    try:
        with open(os.path.join(*pathParts)) as readFile:
            return readFile.read()
    except FileNotFoundError:
        return None


hostRig = MvpnAppRig.buildHost({"MVPN_OPENVPN_ENABLED": "true", "MVPN_IPSEC_ENABLED": "false"})
rootPath = hostRig.rootPath
udpPath = os.path.join(rootPath, "openvpn", "ccd-udp")
tcpPath = os.path.join(rootPath, "openvpn", "ccd-tcp")


def serveManagement(socketPath, commandList):
    """A management socket of one instance: it records each command and answers a kill."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(socketPath)
    server.listen(8)

    def serve():
        while True:
            connection, _ = server.accept()
            with connection, connection.makefile("rw") as stream:
                stream.write(">INFO:OpenVPN Management Interface Version 5\n")
                stream.flush()
                for line in stream:
                    commandList.append(line.strip())
                    if line.startswith("quit"):
                        break
                    stream.write("SUCCESS: common name found, 1 client(s) killed\n")
                    stream.flush()

    threading.Thread(target=serve, daemon=True).start()


udpCommands, tcpCommands = [], []
serveManagement(os.environ["MVPN_OPENVPN_UDP_MANAGEMENT_PATH"], udpCommands)
serveManagement(os.environ["MVPN_OPENVPN_TCP_MANAGEMENT_PATH"], tcpCommands)

sys.stdout = io.StringIO()
from vpnmanager.domain.accounts_storage import AccountsStorage
from vpnmanager.domain.swan_operations import handle_swan_operations
from vpnmanager.schemas import known_request_schemas
from vpnmanager.schemas.auth import AuthPayload
import pydantic


def ask(userName, kind, isAdmin=False, role=None, **fields):
    request = pydantic.parse_obj_as(known_request_schemas, dict(kind=kind, **fields))
    currentUser = AuthPayload(username=userName, is_admin=isAdmin, role=role)
    return asyncio.run(handle_swan_operations(currentUser, request.kind, request))


def createLogin(userName, slug):
    return ask(userName, "swan_create", role="manager", user_id=userName, slug=slug, secret="stand-in-secret", exit_node="vpnother")


accountStore = AccountsStorage()
resultOf(lambda: createLogin("alice", "phone"))
resultOf(lambda: createLogin("alice", "tablet"))

managedMarker = "# managed by vpnmanager\n"
checkRow("a new login gets its client file in the UDP instance, with the address after the server one",
         fileText(udpPath, "alice-phone") == managedMarker + "ifconfig-push 10.23.0.2 255.255.0.0\nifconfig-ipv6-push fd00:23::2/80\n")
checkRow("and in the TCP instance, from its own pools",
         fileText(tcpPath, "alice-phone") == managedMarker + "ifconfig-push 10.24.0.2 255.255.0.0\nifconfig-ipv6-push fd00:24::2/80\n")
checkRow("two logins hold two addresses",
         (fileText(udpPath, "alice-tablet") or "").startswith(managedMarker + "ifconfig-push 10.23.0.3 "))
usersText = fileText(rootPath, "raddb", "users") or ""
checkRow("with IPsec off the login still reaches the RADIUS users file, with no IPsec address",
         'alice-phone Cleartext-Password := "stand-in-secret"' in usersText and "Framed-IP-Address" not in usersText
         and "Framed-IPv6-Address" not in usersText)
checkRow("a second write over two such logins reads them back",
         resultOf(lambda: createLogin("alice", "laptop").kind) == "swan_state"
         and "alice-phone Cleartext-Password" in (fileText(rootPath, "raddb", "users") or ""))
checkRow("the exit rules hold the address of each instance",
         "10.23.0.2 10.30.0.3 # vpnother alice-phone ovpn" in (fileText(rootPath, "data", "ip4-rules.txt") or "")
         and "10.24.0.2 10.30.0.3 # vpnother alice-phone ovpn" in (fileText(rootPath, "data", "ip4-rules.txt") or "")
         and "fd00:23::2 fd00:30::3 # vpnother alice-phone ovpn" in (fileText(rootPath, "data", "ip6-rules.txt") or ""))

answer = resultOf(lambda: ask("alice", "swan_ovpn_config", id="alice-phone"))
profile = getattr(answer, "config", "")
checkRow("the profile request answers the owner",
         getattr(answer, "kind", None) == "swan_ovpn_config" and getattr(answer, "username", None) == "alice")
checkRow("the profile tries UDP, then TCP, and asks for the password",
         "remote vpn.example.test 1194 udp\nremote vpn.example.test 8443 tcp\n" in profile
         and "\nauth-user-pass\n" in profile and "\nremote-cert-tls server\n" in profile)
checkRow("it carries the CA certificate and the tls-crypt key",
         "<ca>\n-----BEGIN CERTIFICATE-----" in profile and "<tls-crypt>\n" in profile and "Static key V1-----" in profile)
checkRow("and no private key and no password", profile != "" and "PRIVATE KEY" not in profile and "stand-in-secret" not in profile)
checkRow("another user gets no profile of it", resultOf(lambda: ask("carol", "swan_ovpn_config", id="alice-phone")) == "AuthFailed")

resultOf(lambda: ask("alice", "swan_block_logout", id="alice-phone"))
checkRow("a blocked login is disabled in both instances",
         (fileText(udpPath, "alice-phone") or "").endswith("\ndisable\n") and (fileText(tcpPath, "alice-phone") or "").endswith("\ndisable\n"))
checkRow("and its live session is ended on both",
         "kill alice-phone" in udpCommands and "kill alice-phone" in tcpCommands)
resultOf(lambda: ask("alice", "swan_unblock", id="alice-phone"))
checkRow("an unblocked login is enabled again", "disable" not in (fileText(udpPath, "alice-phone") or "disable"))

with open(os.path.join(udpPath, "mary-gone"), "w") as staleFile:
    staleFile.write(managedMarker + "ifconfig-push 10.23.0.99 255.255.0.0\n")
with open(os.path.join(udpPath, "kept-by-hand"), "w") as handFile:
    handFile.write("ifconfig-push 10.23.0.98 255.255.0.0\n")
if os.path.exists(os.path.join(tcpPath, "alice-phone")):
    os.remove(os.path.join(tcpPath, "alice-phone"))
resultOf(AccountsStorage.fill_stores_from_accounts)
checkRow("the start writes a lost client file again", fileText(tcpPath, "alice-phone") is not None)
checkRow("removes the file of a login that is gone, and keeps a file made by hand",
         fileText(tcpPath, "alice-phone") is not None and fileText(udpPath, "mary-gone") is None
         and fileText(udpPath, "kept-by-hand") is not None)

udpCommands.clear()
resultOf(lambda: ask("alice", "swan_delete", id="alice-phone"))
checkRow("a deleted login loses its client files and its session",
         "kill alice-phone" in udpCommands and fileText(udpPath, "alice-phone") is None and fileText(tcpPath, "alice-phone") is None)

# the request refuses a user id that is none, and the store a login name too long for the server
for badOwner, refusal in (("eve smith", "ValidationError"), ("eve/../x", "ValidationError"),
                          ("e\nkill x", "ValidationError"), ("e" * 64, "ValueError")):
    checkRow(f"a login name OpenVPN cannot serve is refused and nothing is written: {badOwner[:12]!r}",
             resultOf(lambda: createLogin(badOwner, "phone")) == refusal and accountStore.read(badOwner) == {})


def usersEntry(loginId):
    """The first line of one login in the RADIUS users file."""
    for line in (fileText(rootPath, "raddb", "users") or "").splitlines():
        if line.startswith(loginId + " "):
            return line
    return ""


def standIn(toolName, toolText):
    with open(os.path.join(rootPath, "bin", toolName), "w") as toolFile:
        toolFile.write(toolText)


resultOf(lambda: createLogin("bob", "one"))
resultOf(lambda: ask("bob", "swan_block_logout", id="bob-one"))
resultOf(lambda: createLogin("bob", "two"))
resultOf(lambda: createLogin("carl", "one"))
checkRow("a blocked login stays rejected when another login is written", usersEntry("bob-one") == "bob-one Auth-Type := Reject")
resultOf(lambda: ask("bob", "swan_unblock", id="bob-one"))
checkRow("an unblocked login signs in with its own secret", 'Cleartext-Password := "stand-in-secret"' in usersEntry("bob-one"))

checkRow("a secret with a percent sign, which RADIUS would expand, is refused",
         resultOf(lambda: ask("dora", "swan_create", role="manager", user_id="dora", slug="one", secret="x%{User-Name}",
                              exit_node=None)) == "ValidationError" and accountStore.read("dora") == {})
stored = accountStore.read("carl")
resultOf(lambda: stored["carl-one"].update({"ike-password": "x%{User-Name}"}) or accountStore.write_to_file("carl", stored))
resultOf(AccountsStorage.fill_stores_from_accounts)
checkRow("a stored secret with a percent sign never reaches the users file",
         usersEntry("carl-one") == "carl-one Auth-Type := Reject" and "%{" not in (fileText(rootPath, "raddb", "users") or ""))

standIn("mvpn-hook", "#!/bin/sh\nexit 1\n")
udpCommands.clear()
checkRow("a block whose hook fails says so",
         resultOf(lambda: ask("bob", "swan_block_logout", id="bob-two")) == "CalledProcessError")
checkRow("and still ends the session", "kill bob-two" in udpCommands)
udpCommands.clear()
resultOf(lambda: ask("mallory", "swan_block_logout", id="bob-two"))
resultOf(lambda: ask("mallory", "swan_delete", id="bob-two"))
checkRow("a user with no right to a login ends no session of it", udpCommands == [])


def repeatWrite():
    return ask("erin", "swan_create", role="manager", user_id="erin", slug="one", secret="stand-in-secret", exit_node=None)


resultOf(repeatWrite)
checkRow("the same write again after a failed hook runs the hook again", resultOf(repeatWrite) == "CalledProcessError")
standIn("mvpn-hook", MvpnAppRig.HOOK_STANDIN)
resultOf(repeatWrite)

oldMask = os.umask(0o077)
resultOf(lambda: createLogin("fred", "x.new"))
resultOf(lambda: createLogin("fred", "x"))
os.umask(oldMask)
dotFile = os.path.join(udpPath, "fred-x.new")
dotBefore = fileText(dotFile)
resultOf(lambda: ask("fred", "swan_block_logout", id="fred-x"))
checkRow("writing the client file of one login leaves that of a login whose name ends in .new",
         dotBefore is not None and fileText(dotFile) == dotBefore)
checkRow("the server, which dropped root, reads a client file under any umask of the service",
         os.path.exists(dotFile) and os.stat(dotFile).st_mode & 0o777 == 0o644)

os.environ["MVPN_AWG_ENABLED"] = "true"
resultOf(lambda: createLogin("gail", "one"))
resultOf(lambda: createLogin("gail", "two"))
standIn("sudo", "#!/bin/sh\nexit 1\n")
checkRow("a peer awg does not remove fails the block",
         resultOf(lambda: ask("gail", "swan_block_logout", id="gail-one")) == "CalledProcessError")
checkRow("and the delete", resultOf(lambda: ask("gail", "swan_delete", id="gail-two")) == "CalledProcessError")
standIn("sudo", MvpnAppRig.SUDO_STANDIN)


def createFor(userId):
    return ask("hank", "swan_create", role="manager", user_id=userId, slug="one", secret="stand-in-secret", exit_node=None)


for badUser in ("x\n[Peer]", "two words", "-lead", "a%b", "", "u" * 65):
    checkRow("a user id that may not reach a conf is refused: " + repr(badUser[:12]),
             resultOf(lambda: createFor(badUser)) == "ValidationError" and accountStore.read("hank") == {})

stored = accountStore.read("carl")
stored["eve\n[Peer]-one"] = dict(stored["carl-one"], id="eve\n[Peer]-one", **{"wg-private": "wg-private-eve", "offset": 900})
resultOf(lambda: accountStore.write_to_file("carl", stored))
refilled = resultOf(AccountsStorage.fill_stores_from_accounts)
written = (fileText(rootPath, "raddb", "users") or "") + (fileText(os.environ["MVPN_WG_CONFIG_PATH"]) or "")
checkRow("a stored login name that may not reach a conf is written nowhere, and the others are",
         refilled is None and "eve" not in written and "#carl-one" in written and usersEntry("carl-one") != "")


# a service with no access to the charon socket lists and ends sessions through sudo
from vpnmanager.domain import swan_operations

sudoLog = os.path.join(rootPath, "state", "swan-sudo.log")
standIn("sudo", "#!/bin/sh\necho \"$*\" >> " + sudoLog + "\n[ \"$2\" != list ] || printf '%s' '[{\"ike\": {\"uniqueid\": \"7\", \"remote-eap-id\": \"carl-one\"}}]'\n")
vpnmanager_config = sys.modules["vpnmanager.config"]
vpnmanager_config.SWAN_COMMAND = "/usr/local/sbin/mvpn-swan"
vpnmanager_config.IPSEC_ENABLED = True
swan_operations.local_state["session"] = None
resultOf(lambda: swan_operations._handle_logout("carl-one"))
checkRow("with the strongSwan command set, sessions are listed and ended through sudo",
         (fileText(sudoLog) or "").splitlines() == ["/usr/local/sbin/mvpn-swan list", "/usr/local/sbin/mvpn-swan terminate 7"])
vpnmanager_config.SWAN_COMMAND = None
vpnmanager_config.IPSEC_ENABLED = False
swan_operations.local_state["session"] = None
standIn("sudo", MvpnAppRig.SUDO_STANDIN)


def startWith(settings, unsetName=None):
    childEnv = dict(os.environ)
    childEnv.update(settings)
    childEnv.pop(unsetName, None)
    return subprocess.run([sys.executable, "-c", "import vpnmanager.config"], env=childEnv, capture_output=True, text=True)


for settingName in ("SERVER_HOST", "UDP_PORT", "TCP_PORT", "CA_PATH", "TLS_CRYPT_PATH", "UDP_CCD_PATH", "TCP_CCD_PATH",
                    "UDP_MANAGEMENT_PATH", "TCP_MANAGEMENT_PATH", "UDP_VPN_POOL_IPV4", "UDP_VPN_POOL_IPV6",
                    "TCP_VPN_POOL_IPV4", "TCP_VPN_POOL_IPV6"):
    started = startWith({}, "MVPN_OPENVPN_" + settingName)
    checkRow(f"the start stops with no MVPN_OPENVPN_{settingName}",
             started.returncode != 0 and f"MVPN_OPENVPN_{settingName} is not set" in started.stderr)
started = startWith({"MVPN_OPENVPN_TCP_VPN_POOL_IPV4": "10.23.128.0/17"})
checkRow("the start stops where the two instances share addresses", started.returncode != 0 and "overlap" in started.stderr)

sys.stdout = checkOut
print(f"{failCount} failed")
sys.exit(1 if failCount else 0)
