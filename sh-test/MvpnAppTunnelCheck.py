"""The WireGuard and AmneziaWG confs the application keeps.

Run by MvpnAppTunnelCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made: the two confs, the wg and awg
stand-ins and the sudo stand-in that records the runtime calls the AmneziaWG service makes.
"""

import importlib
import os
import re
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


def wgText():
    return open(os.path.join(hostRig.rootPath, "wireguard", "wg0.conf")).read()


def awgText():
    return open(os.path.join(hostRig.rootPath, "amnezia", "awg0.conf")).read()


from vpnmanager.domain.accounts_storage import AccountsStorage

accountStore = AccountsStorage()
accountStore.write("bob", "alice", "phone", "secret-1", "vpnhost")

wgInterface = (
    "[Interface]\nAddress = 10.21.255.254/16, fd00:21::/80\nPrivateKey = wg-server-key\n"
    "ListenPort = 40127\nTable = off\n"
)
awgInterface = (
    "[Interface]\nPrivateKey = awg-server-key\nListenPort = 40128\n"
    "Address = 10.22.255.254/16, fd00:22::/80\nTable = off\n"
    "Jc = 11\nJmin = 22\nJmax = 33\nS1 = 44\nS2 = 55\nH1 = 66\nH2 = 77\nH3 = 88\nH4 = 99\n"
)
phoneWgPeer = "#alice-phone\n[Peer]\nPublicKey = wg-public-wg-private-1\nAllowedIPs = 10.21.0.1/32\n"
phoneAwgPeer = "#alice-phone\n[Peer]\nPublicKey = awg-public-awg-private-1\nAllowedIPs = 10.22.0.1/32\n"

checkRow("a written login gets a peer block in the wg conf, after the interface and one blank line",
         wgText() == wgInterface + "\n" + phoneWgPeer)
checkRow("a written login gets a peer block in the awg conf, and the interface block stays as it was",
         awgText() == awgInterface + "\n" + phoneAwgPeer)
checkRow("the awg peer is set on the running interface through sudo",
         hostRig.sudoCalls() == ["/usr/local/sbin/mvpn-awg-peer add awg-public-awg-private-1 10.22.0.1/32"])

accountStore.write("bob", "alice", "tablet", "secret-2", "vpnhost")
tabletWgPeer = "#alice-tablet\n[Peer]\nPublicKey = wg-public-wg-private-2\nAllowedIPs = 10.21.0.2/32\n"
tabletAwgPeer = "#alice-tablet\n[Peer]\nPublicKey = awg-public-awg-private-2\nAllowedIPs = 10.22.0.2/32\n"
checkRow("a second login gets its own peer block at the address of its own offset",
         wgText() == wgInterface + "\n" + phoneWgPeer + "\n" + tabletWgPeer
         and awgText() == awgInterface + "\n" + phoneAwgPeer + "\n" + tabletAwgPeer)

accountStore.write("bob", "alice", "phone", "secret-new", "vpnhost")
checkRow("writing a login again adds no second peer and keeps its first block",
         wgText() == wgInterface + "\n" + phoneWgPeer + "\n" + tabletWgPeer
         and awgText() == awgInterface + "\n" + phoneAwgPeer + "\n" + tabletAwgPeer)

wgUserConfig = accountStore.wg_config("alice", "alice-phone")
checkRow("the wg profile is the client conf for the login's address and key",
         wgUserConfig == '\n'.join([
             "[Interface]",
             "Address = 10.21.0.1/32",
             "PrivateKey = wg-private-1",
             "DNS = 8.8.8.8, 8.8.4.4",
             "",
             "[Peer]",
             "PublicKey = wg-public-wg-server-key",
             "Endpoint = vpn.example.test:40127",
             "AllowedIPs = 0.0.0.0/0, ::/0",
             "PersistentKeepalive = 30"]))
awgUserConfig = accountStore.awg_config("alice", "alice-phone")
checkRow("the awg profile is the client conf for the login's address, key and obfuscation options",
         awgUserConfig == '\n'.join([
             "[Interface]",
             "Address = 10.22.0.1/32",
             "PrivateKey = awg-private-1",
             "DNS = 8.8.8.8, 8.8.4.4",
             "Jc = 11",
             "Jmin = 22",
             "Jmax = 33",
             "S1 = 44",
             "S2 = 55",
             "H1 = 66",
             "H2 = 77",
             "H3 = 88",
             "H4 = 99",
             "",
             "[Peer]",
             "PublicKey = awg-public-awg-server-key",
             "Endpoint = vpn.example.test:40128",
             "AllowedIPs = 0.0.0.0/0, ::/0",
             "PersistentKeepalive = 30"]))

accountStore.block("alice", "alice-phone")
checkRow("a blocked login has every line of its wg peer block marked disabled, and no other block",
         wgText() == wgInterface + "\n"
         + "#! #alice-phone\n#! [Peer]\n#! PublicKey = wg-public-wg-private-1\n#! AllowedIPs = 10.21.0.1/32\n"
         + "\n" + tabletWgPeer)
checkRow("a blocked login has every line of its awg peer block marked disabled",
         awgText() == awgInterface + "\n"
         + "#! #alice-phone\n#! [Peer]\n#! PublicKey = awg-public-awg-private-1\n#! AllowedIPs = 10.22.0.1/32\n"
         + "\n" + tabletAwgPeer)
checkRow("a blocked login's awg peer is removed from the running interface through sudo",
         hostRig.sudoCalls()[-1] == "/usr/local/sbin/mvpn-awg-peer remove awg-public-awg-private-1")

accountStore.block("alice", "alice-phone")
checkRow("blocking a blocked login again leaves the confs and the sudo log as they were",
         "#! #! " not in wgText() and "#! #! " not in awgText()
         and hostRig.sudoCalls()[-1] == "/usr/local/sbin/mvpn-awg-peer remove awg-public-awg-private-1")

accountStore.unblock("alice", "alice-phone")
checkRow("an unblocked login has its wg block back as it was",
         wgText() == wgInterface + "\n" + phoneWgPeer + "\n" + tabletWgPeer)
checkRow("an unblocked login has its awg block back and is set on the running interface again",
         awgText() == awgInterface + "\n" + phoneAwgPeer + "\n" + tabletAwgPeer
         and hostRig.sudoCalls()[-1] == "/usr/local/sbin/mvpn-awg-peer add awg-public-awg-private-1 10.22.0.1/32")

accountStore.delete("alice", "alice-tablet")
checkRow("a deleted login has its wg peer block and the blank line before it removed",
         wgText() == wgInterface + "\n" + phoneWgPeer)
checkRow("a deleted login has its awg peer block removed and its peer taken off the running interface",
         awgText() == awgInterface + "\n" + phoneAwgPeer
         and hostRig.sudoCalls()[-1] == "/usr/local/sbin/mvpn-awg-peer remove awg-public-awg-private-2")

accountStore.write("bob", "alice", "tablet", "secret-3", "vpnhost")
accountStore.block("alice", "alice-tablet")
AccountsStorage.fill_stores_from_accounts()
rebuiltTabletWg = "#! #alice-tablet\n#! [Peer]\n#! PublicKey = wg-public-wg-private-3\n#! AllowedIPs = 10.21.0.2/32\n"
rebuiltTabletAwg = "#! #alice-tablet\n#! [Peer]\n#! PublicKey = awg-public-awg-private-3\n#! AllowedIPs = 10.22.0.2/32\n"
def peerBlocks(confText):
    """The peer blocks of a conf, each from its comment line to its allowed IPs line."""
    return re.findall(r"(?:#! )?#[^\n]*\n(?:#! )?\[Peer\]\n(?:#! )?PublicKey[^\n]*\n(?:#! )?AllowedIPs[^\n]*\n", confText)


checkRow("a rebuild from the account files puts every login back as one peer block in each conf",
         sorted(peerBlocks(wgText())) == sorted([phoneWgPeer, rebuiltTabletWg])
         and sorted(peerBlocks(awgText())) == sorted([phoneAwgPeer, rebuiltTabletAwg])
         and wgText().startswith(wgInterface) and awgText().startswith(awgInterface))
checkRow("a rebuild writes a blocked login's peer block as a disabled block",
         rebuiltTabletWg in wgText() and rebuiltTabletAwg in awgText())

accounts = accountStore.read("alice")
del accounts["alice-phone"]["awg-private"]
accountStore.write_to_file("alice", accounts)
awgConfig = accountStore.awg_config("alice", "alice-phone")
checkRow("an awg profile for a login with no awg key makes one, stores it and returns its config",
         accountStore.read("alice")["alice-phone"]["awg-private"] is not None
         and "PrivateKey = " + accountStore.read("alice")["alice-phone"]["awg-private"] in awgConfig
         and "Address = 10.22.0.1/32" in awgConfig)

for toolName, readerName in (("wg", "get_wg_latest_handshake"), ("wg", "get_wg_transfer"),
                             ("awg", "get_awg_latest_handshake"), ("awg", "get_awg_transfer")):
    hostRig.breakTool(toolName)
    try:
        getattr(AccountsStorage, readerName)()
        readerRaised = False
    except Exception:
        readerRaised = True
    checkRow(readerName + " reports an error when " + toolName + " fails", readerRaised)
    hostRig.breakTool(toolName, False)

os.environ["MVPN_AWG_ENABLED"] = "false"
import vpnmanager.config
import vpnmanager.domain.credentials_storage
import vpnmanager.domain.dhcp
import vpnmanager.domain.wireguard_service
import vpnmanager.domain.awg_service
import vpnmanager.domain.accounts_storage
importlib.reload(vpnmanager.config)
importlib.reload(vpnmanager.domain.credentials_storage)
importlib.reload(vpnmanager.domain.dhcp)
importlib.reload(vpnmanager.domain.wireguard_service)
importlib.reload(vpnmanager.domain.awg_service)
disabledStorage = importlib.reload(vpnmanager.domain.accounts_storage)

awgBefore = awgText()
sudoBefore = list(hostRig.sudoCalls())
offStore = disabledStorage.AccountsStorage()
offStore.write("carol", "dave", "bare", "secret-4", "")
checkRow("with AmneziaWG off a new login holds no awg key and no awg peer is written or called",
         offStore.read("dave")["dave-bare"]["awg-private"] is None
         and awgText() == awgBefore
         and hostRig.sudoCalls() == sudoBefore)
checkRow("with AmneziaWG off a new login still gets its wg peer and interface call",
         "#dave-bare\n[Peer]\nPublicKey = wg-public-wg-private-4\nAllowedIPs = 10.21.0.3/32\n" in wgText())
try:
    offStore.awg_config("dave", "dave-bare")
    refusedReason = ""
except Exception as refusal:
    refusedReason = str(refusal)
checkRow("with AmneziaWG off an awg profile request is refused with the server message",
         refusedReason == "AWG not enabled on this server")

# the block mvpn-mesh keeps in the wg conf, after the peers the manager wrote
MESH_BLOCK = ("# mvpn-mesh one begin\n[Peer]\nPublicKey = mesh-key-1\nAllowedIPs = 10.255.0.21/32, fc10:ffff::21/128\n"
              "[Peer]\nPublicKey = mesh-key-2\nAllowedIPs = 10.255.0.22/32, fc10:ffff::22/128\n# mvpn-mesh one end\n")
meshConfPath = os.path.join(hostRig.rootPath, "wireguard", "wg0.conf")
offStore.write("bob", "meshy", "before", "s", "vpnhost")
open(meshConfPath, "a").write(MESH_BLOCK)
for stepName, meshStep in (("a new login", lambda: offStore.write("bob", "meshy", "after", "s", "vpnhost")),
                           ("a block", lambda: offStore.block("meshy", "meshy-before")),
                           ("an unblock", lambda: offStore.unblock("meshy", "meshy-before")),
                           ("a delete of the peer before the block", lambda: offStore.delete("meshy", "meshy-before")),
                           ("a delete of the peer after the block", lambda: offStore.delete("meshy", "meshy-after")),
                           ("a start rebuild", disabledStorage.AccountsStorage.fill_stores_from_accounts)):
    meshStep()
    checkRow(stepName + " keeps the mesh block of the wg conf whole", "\n" + MESH_BLOCK in open(meshConfPath).read())

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
