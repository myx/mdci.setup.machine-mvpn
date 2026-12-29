"""The direct networks of a server.

Run by MvpnAppDirectCheck.test.sh from data/vpnmanager-app, with a Python that holds the
packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.
"""

import os
import subprocess
import sys
from ipaddress import ip_address, ip_network

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import MvpnAppRig

DIRECT_NETWORKS = "198.51.100.0/24 203.0.113.7 2001:db8:5::/48"

hostRig = MvpnAppRig.buildHost({"MVPN_DIRECT_NETWORKS": DIRECT_NETWORKS, "MVPN_OPENVPN_ENABLED": "true"})
checkOut = sys.stdout
sys.stdout = open(os.devnull, "w")

failCount = 0


def checkRow(rowTitle, rowHolds):
    global failCount
    print(("ok   " if rowHolds else "FAIL ") + rowTitle, file=checkOut)
    failCount += 0 if rowHolds else 1


def allowedNetworks(profileText):
    for profileLine in profileText.splitlines():
        if profileLine.startswith("AllowedIPs = "):
            return [ip_network(netText) for netText in profileLine[len("AllowedIPs = "):].split(", ")]
    return []


def inTunnel(profileText, addressText):
    return any(ip_address(addressText) in network for network in allowedNetworks(profileText))


from vpnmanager.domain.accounts_storage import AccountsStorage

accountStore = AccountsStorage()
accountStore.write("bob", "bob", "phone", "secret-1", "vpnother", {"allow-lan": None})

for profileName, profileText in (("WireGuard", accountStore.wg_config("bob", "bob-phone")), ("AmneziaWG", accountStore.awg_config("bob", "bob-phone"))):
    checkRow(f"the {profileName} profile keeps every direct network out of the tunnel",
             bool(allowedNetworks(profileText)) and not any(inTunnel(profileText, addressText) for addressText in ("198.51.100.0", "198.51.100.255", "203.0.113.7", "2001:db8:5::1")))
    checkRow(f"and sends every other address into it, the ones beside a direct network too",
             all(inTunnel(profileText, addressText) for addressText in ("198.51.99.255", "198.51.101.0", "203.0.113.6", "203.0.113.8", "8.8.8.8", "10.0.0.1", "2001:db8:6::1", "2001:db8:4:ffff::1")))

ovpnProfile = accountStore.ovpn_config("bob", "bob-phone")
checkRow("the OpenVPN profile routes each direct IPv4 network by the client's own gateway",
         "route 198.51.100.0 255.255.255.0 net_gateway\n" in ovpnProfile and "route 203.0.113.7 255.255.255.255 net_gateway\n" in ovpnProfile)

limitRows = open(os.path.join(hostRig.rootPath, "data", "limit-rules.txt")).read().splitlines()
checkRow("the firewall gets a row for each direct network",
         [row for row in limitRows if row.startswith("mvpnDirect ")] == ["mvpnDirect 198.51.100.0/24", "mvpnDirect 2001:db8:5::/48", "mvpnDirect 203.0.113.7/32"])
exitRows = open(os.path.join(hostRig.rootPath, "data", "ip4-rules.txt")).read()
checkRow("the login keeps its exit rules: the direct networks are not taken out of them", "vpnother bob-phone wg" in exitRows)


def settingStart(networksText):
    return subprocess.run([sys.executable, "-c", "import vpnmanager.config ; print(len(vpnmanager.config.DIRECT_NETWORKS))"],
                          env=dict(os.environ, MVPN_DIRECT_NETWORKS=networksText), capture_output=True, text=True)


emptyStart = settingStart("")
checkRow("with no direct network the manager starts and holds none", emptyStart.returncode == 0 and emptyStart.stdout.strip() == "0")
for badText in ("198.51.100.1/24", "mail.example.test"):
    badStart = settingStart(badText)
    checkRow(f"a word that is no network stops the start and names the setting: {badText}",
             badStart.returncode != 0 and "MVPN_DIRECT_NETWORKS" in badStart.stderr)

import vpnmanager.config

vpnmanager.config.DIRECT_NETWORKS = []
plainProfile = accountStore.wg_config("bob", "bob-phone")
checkRow("with no direct network the profile sends everything, as before", "AllowedIPs = 0.0.0.0/0, ::/0\n" in plainProfile)

print(f"{failCount} failed", file=checkOut)
sys.exit(failCount)
