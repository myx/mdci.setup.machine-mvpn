"""The settings of a login that allow or disable the LAN, the Internet and the routing to other nodes.

Run by MvpnAppLimitCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

The application runs the real hook commands of the package, and the real firewall script
runs beside them, each with ipfw a stand-in that records its calls. The check replays the
calls into tables and rules, and asks them whether a packet of a login goes on.
"""

import asyncio
import json
import os
import subprocess
import sys
from ipaddress import ip_address, ip_network

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import MvpnAppRig

machineRoot = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
hostRig = MvpnAppRig.buildHost()
checkOut = sys.stdout
sys.stdout = open(os.devnull, "w")

failCount = 0


def checkRow(rowTitle, rowHolds):
    global failCount
    print(("ok   " if rowHolds else "FAIL ") + rowTitle, file=checkOut)
    failCount += 0 if rowHolds else 1


# the host commands with /usr/local moved into the stand-in host, and their tools as stand-ins
rootPath = hostRig.rootPath
stubPath = os.path.join(rootPath, "hook-bin")
etcPath = os.path.join(rootPath, "etc")
callsPath = os.path.join(rootPath, "state", "ipfw.log")
for folderPath in (stubPath, os.path.join(etcPath, "vpnmanager"), os.path.join(etcPath, "mvpn"), os.path.join(etcPath, "ipfw.d")):
    os.makedirs(folderPath)
os.symlink(os.path.join(rootPath, "data"), os.path.join(etcPath, "vpnmanager", "data"))


# a client of the mesh behind another node is reached through that node
clusterPath = os.path.join(rootPath, "data", "swan-cluster.conf")
with open(clusterPath, "w") as clusterFile:
    json.dump({**MvpnAppRig.CLUSTER_CONF, "clients": {"vpnclient": {"ip": "10.31.0.5", "ip6": "fd00:31::5", "via": "vpnother"}}}, clusterFile)


def placeCommand(targetPath, commandText):
    with open(targetPath, "w") as commandFile:
        commandFile.write(commandText)
    os.chmod(targetPath, 0o755)


def movedText(relativePath):
    with open(os.path.join(machineRoot, relativePath)) as sourceFile:
        return (sourceFile.read()
                .replace("/usr/local/etc/", etcPath + "/")
                .replace("/usr/local/sbin/", machineRoot + "/data/os-commands/")
                .replace("/sbin/ipfw", "ipfw")
                .replace("\nPATH=", "\nPATH=" + stubPath + ":"))


placeCommand(os.path.join(stubPath, "ipfw"), "#!/bin/sh\necho \"$*\" >> \"" + callsPath + "\"\n")
for stubName, stubStatus in (("logger", 0), ("service", 1), ("wg", 1), ("awg", 1)):
    placeCommand(os.path.join(stubPath, stubName), "#!/bin/sh\nexit " + str(stubStatus) + "\n")
placeCommand(os.path.join(rootPath, "hook-root"), movedText("data/os-commands/mvpn-hook-root"))
placeCommand(os.path.join(rootPath, "bin", "mvpn-hook"),
             movedText("data/os-commands/mvpn-hook").replace("sudo " + machineRoot + "/data/os-commands/mvpn-hook-root",
                                                            "sh " + rootPath + "/hook-root 2>> " + rootPath + "/state/hook.err"))
placeCommand(os.path.join(rootPath, "firewall"), movedText("data/mvpn-machine/ipfw.rules"))
with open(os.path.join(etcPath, "mvpn", "machine.conf"), "w") as confFile:
    confFile.write("mvpnWanInterface=wan\nmvpnSshPort=2222\nmvpnAmneziawgTransitPools=\n")


def runFirewall():
    subprocess.run(["sh", os.path.join(rootPath, "firewall")], check=True, capture_output=True,
                   env={**os.environ, "PATH": stubPath + ":" + os.environ["PATH"]})


def ipfwCalls():
    if not os.path.exists(callsPath):
        return []
    with open(callsPath) as callsFile:
        return [[word for word in line.split() if word not in ("-q", "-f", "-qf")] for line in callsFile]


def replayed(calls):
    """The tables and the numbered rules these ipfw calls leave."""
    tables, rules = {}, []
    for words in calls:
        if words[:1] == ["add"]:
            rules.append((int(words[1]), words[2:]))
        elif words[:1] == ["table"]:
            tableName, action = words[1], words[2]
            if action == "create":
                tables.setdefault(tableName, set())
            elif action == "add":
                tables[tableName].add(words[3])
            elif action == "flush":
                tables[tableName].clear()
            elif action == "swap":
                tables[tableName], tables[words[3]] = tables[words[3]], tables[tableName]
            elif action == "destroy":
                del tables[tableName]
    return tables, sorted(rules, key=lambda rule: rule[0])


def holds(tables, tableWord, address):
    return any(address in ip_network(entry, strict=False) for entry in tables.get(tableWord[len("table("):-1], ()))


def passes(source, target, calls=None):
    """Whether a packet of this pair gets past the rules under 200, where the limits of the logins stand."""
    tables, rules = replayed(ipfwCalls() if calls is None else calls)
    skipTo = 0
    for number, words in rules:
        if number >= 200:
            break
        if number < skipTo or words[0] not in ("deny", "skipto"):
            continue
        sideText = words[words.index("from") + 1:]
        fromWord, toWords = sideText[0], sideText[2:]
        toNot = toWords[0] == "not"
        toWord = toWords[1] if toNot else toWords[0]
        if fromWord != "any" and not holds(tables, fromWord, ip_address(source)):
            continue
        if toWord != "any" and holds(tables, toWord, ip_address(target)) == toNot:
            continue
        if words[0] == "deny":
            return False
        skipTo = int(words[1])
    return True


from vpnmanager.domain.accounts_storage import AccountsStorage
from vpnmanager.domain.os_config_service import OsConfigService
from vpnmanager.domain.swan_operations import handle_swan_operations
from vpnmanager.schemas.auth import AuthPayload
from vpnmanager.schemas.swan import SwanCreate, SwanUpdate

accountStore = AccountsStorage()


def ask(requestClass, slug, exitNode="", **settings):
    request = requestClass(kind=requestClass.__fields__["kind"].default, user_id="alice", slug=slug, secret="secret-" + slug, exit_node=exitNode, **settings)
    asyncio.new_event_loop().run_until_complete(
        handle_swan_operations(AuthPayload(username="alice", is_admin=False, role="manager", state=None), request.kind, request))


def addresses(slug):
    """The IPsec and WireGuard addresses of the login, of each family."""
    offset = accountStore.read("alice")["alice-" + slug]["offset"]
    return [f"10.20.0.{offset}", f"fd00:20::{offset:x}:0:1", f"10.21.0.{offset}", f"10.22.0.{offset}"]


def reaches(slug, targets):
    """True where every address of the login reaches every target of its family, False where none does, else None."""
    answers = {passes(source, target) for source in addresses(slug) for target in targets
               if ip_address(source).version == ip_address(target).version}
    return answers.pop() if len(answers) == 1 else None


def fileText(folderName, fileName):
    filePath = os.path.join(rootPath, folderName, fileName)
    if not os.path.exists(filePath):
        return ""
    with open(filePath) as readFile:
        return readFile.read()


LAN = ["192.168.7.7", "10.99.0.1", "fd12::5"]
INTERNET = ["198.51.100.9", "2001:db8::9"]
NODES = ["10.30.0.3", "fd00:30::3", "fd00:30::77", "10.31.0.5", "fd00:31::5"]
SETTING_KEYS = ("allow-lan", "allow-internet", "allow-nodes")

runFirewall()
ask(SwanCreate, "plain", "vpnother")
ask(SwanCreate, "nolan", "vpnother", allow_lan=False)
ask(SwanCreate, "nonet", "vpnother", allow_internet=False)
ask(SwanCreate, "nonodes", "vpnother", allow_nodes=False)

stored = accountStore.read("alice")
checkRow("a login made with no settings holds none of them, as a login of swan",
         not any(key in stored["alice-plain"] for key in SETTING_KEYS))
checkRow("and reaches the LAN, the Internet and the other nodes, as before",
         reaches("plain", LAN) is True and reaches("plain", INTERNET) is True and reaches("plain", NODES) is True)
checkRow("a setting a request says is kept in the account file, the others are not written",
         stored["alice-nolan"].get("allow-lan") is False and "allow-internet" not in stored["alice-nolan"])

checkRow("LAN disabled: the node refuses every address of the login to the LAN", reaches("nolan", LAN) is False)
checkRow("LAN disabled: the Internet and the other nodes pass", reaches("nolan", INTERNET) is True and reaches("nolan", NODES) is True)
checkRow("Internet disabled: the node refuses every address of the login to the Internet", reaches("nonet", INTERNET) is False)
checkRow("Internet disabled: the LAN and the other nodes pass", reaches("nonet", LAN) is True and reaches("nonet", NODES) is True)
checkRow("other nodes disabled: the node refuses every address of the login to the other nodes", reaches("nonodes", NODES) is False)
checkRow("other nodes disabled: the LAN and the Internet pass", reaches("nonodes", LAN) is True and reaches("nonodes", INTERNET) is True)
checkRow("the packets back to a limited login are not refused",
         all(passes(target, addresses(slug)[0]) for slug in ("nolan", "nonet", "nonodes") for target in ("192.168.7.7", "198.51.100.9", "10.30.0.3")))

exitRows = fileText("data", "ip4-rules.txt") + fileText("data", "ip6-rules.txt")
checkRow("a login with no limit is still sent to its exit node", " alice-plain " in exitRows and " alice-nolan " in exitRows)
checkRow("a login with the Internet or the other nodes disabled is sent to no exit node",
         " alice-nonet " not in exitRows and " alice-nonodes " not in exitRows)

ask(SwanUpdate, "nolan")
checkRow("a change that says nothing of the settings, as the portal sends it, keeps them",
         accountStore.read("alice")["alice-nolan"].get("allow-lan") is False and reaches("nolan", LAN) is False)
ask(SwanUpdate, "nolan", allow_lan=True)
checkRow("a change that allows the LAN again lets the login pass", reaches("nolan", LAN) is True)
ask(SwanUpdate, "nolan", allow_lan=False)

# a reboot empties the tables, and the firewall script runs before the service starts
bootStart = len(ipfwCalls())
runFirewall()
bootCalls = ipfwCalls()[bootStart:]
checkRow("after a reboot the limits hold before the service starts",
         not passes(addresses("nolan")[0], "192.168.7.7", bootCalls)
         and not passes(addresses("nonet")[0], "198.51.100.9", bootCalls)
         and not passes(addresses("nonodes")[0], "10.30.0.3", bootCalls)
         and passes(addresses("plain")[0], "192.168.7.7", bootCalls))

liveTables = ("mvpnNodes", "mvpnNoLan", "mvpnNoInternet", "mvpnNoNodes")
checkRow("no table in use is emptied while it is loaded again",
         any(words[:1] == ["table"] and words[2] == "swap" for words in ipfwCalls())
         and not any(words[:1] == ["table"] and words[1] in liveTables and words[2] == "flush" for words in ipfwCalls()))

# a server in no mesh still enforces the two settings that need no mesh
OsConfigService._hostname = "elsewhere"
ask(SwanUpdate, "nolan")
OsConfigService().generate_all_configs(at_start=True)
checkRow("a server in no mesh refuses a disabled LAN and a disabled Internet all the same",
         reaches("nolan", LAN) is False and reaches("nonet", INTERNET) is False and reaches("plain", LAN) is True)
## the hook commands trace to stderr: every line that is not a trace line is an error
checkRow("the hook commands printed no error", all(line.startswith("+") for line in fileText("state", "hook.err").splitlines()))

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
