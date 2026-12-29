"""The RADIUS users file the application keeps.

Run by MvpnAppRaddbCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made: the RADIUS users file is the
one at MVPN_CREDENTIALS_EXPORT_PATH.
"""

import os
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


def entryOf(loginName):
    """The RADIUS entry of the login as it stands in the users file, or None."""
    usersText = open(os.path.join(hostRig.rootPath, "raddb", "users")).read()
    for block in usersText.split("\n\n"):
        if block.startswith(loginName + " "):
            return block
    return None


def entryCount():
    usersText = open(os.path.join(hostRig.rootPath, "raddb", "users")).read()
    return len([block for block in usersText.split("\n\n") if block.strip()])


from vpnmanager.domain.accounts_storage import AccountsStorage
from vpnmanager.domain.credentials_storage import CredentialsStorage

accountStore = AccountsStorage()
accountStore.write("bob", "alice", "phone", "secret-1", "vpnhost")

phoneEntry = entryOf("alice-phone")
checkRow("a written login has an entry whose line names it and its cleartext password",
         phoneEntry is not None
         and phoneEntry.splitlines()[0] == 'alice-phone Cleartext-Password := "secret-1"')
checkRow("the entry carries the IPv6 and IPv4 address of its offset in the pools",
         '      Framed-Ipv6-Address := "fd00:20::1:0:1",' in phoneEntry.splitlines()
         and '      Framed-Ip-Address := "10.20.0.1",' in phoneEntry.splitlines())
checkRow("the entry carries the netmask and the three DNS servers",
         '      Framed-Ip-Netmask := "0.0.0.0/32",' in phoneEntry.splitlines()
         and '      Dns-Server-Ipv6-Address := "2001:4860:4860::8888",' in phoneEntry.splitlines()
         and '      Ms-Primary-Dns-Server := "8.8.8.8",' in phoneEntry.splitlines()
         and '      Ms-Secondary-Dns-Server := "8.8.4.4"' in phoneEntry.splitlines())
checkRow("the entry is the block the server reads: six-space attributes joined by commas, then a blank line",
         phoneEntry == '\n'.join([
             'alice-phone Cleartext-Password := "secret-1"',
             '      Framed-Ipv6-Address := "fd00:20::1:0:1",',
             '      Framed-Ip-Address := "10.20.0.1",',
             '      Framed-Ip-Netmask := "0.0.0.0/32",',
             '      Dns-Server-Ipv6-Address := "2001:4860:4860::8888",',
             '      Ms-Primary-Dns-Server := "8.8.8.8",',
             '      Ms-Secondary-Dns-Server := "8.8.4.4"'])
         and open(os.path.join(hostRig.rootPath, "raddb", "users")).read().endswith('\n\n'))

accountStore.write("bob", "alice", "phone", "secret-new", "vpnhost")
phoneEntry = entryOf("alice-phone")
checkRow("writing the login again changes its password and adds no second entry",
         entryCount() == 1
         and phoneEntry.splitlines()[0] == 'alice-phone Cleartext-Password := "secret-new"'
         and '      Framed-Ip-Address := "10.20.0.1",' in phoneEntry.splitlines())

accountStore.write("carol", "alice", "tablet", "secret-2", "vpnhost")
accountStore.write("dave", "bob", "laptop", "secret-3", "")
checkRow("each login has one entry, at the address of its own offset",
         entryCount() == 3
         and '      Framed-Ip-Address := "10.20.0.2",' in entryOf("alice-tablet").splitlines()
         and '      Framed-Ipv6-Address := "fd00:20::2:0:1",' in entryOf("alice-tablet").splitlines()
         and '      Framed-Ip-Address := "10.20.0.3",' in entryOf("bob-laptop").splitlines()
         and '      Framed-Ipv6-Address := "fd00:20::3:0:1",' in entryOf("bob-laptop").splitlines())

accountStore.block("alice", "alice-phone")
blockedEntry = entryOf("alice-phone")
checkRow("a blocked login is rejected by its own line",
         blockedEntry.splitlines()[0] == "alice-phone Auth-Type := Reject")
checkRow("a blocked login keeps its password and address as attributes",
         '      Cleartext-Password := "secret-new",' in blockedEntry.splitlines()
         and '      Framed-Ipv6-Address := "fd00:20::1:0:1",' in blockedEntry.splitlines()
         and '      Framed-Ip-Address := "10.20.0.1",' in blockedEntry.splitlines())
checkRow("a blocked login ends its attributes with Blocked := True",
         blockedEntry.splitlines()[-1] == "      Blocked := True"
         and blockedEntry.count("Blocked := True") == 1)
checkRow("blocking one login leaves the other entries as they were",
         entryCount() == 3
         and entryOf("alice-tablet").splitlines()[0] == 'alice-tablet Cleartext-Password := "secret-2"'
         and entryOf("bob-laptop").splitlines()[0] == 'bob-laptop Cleartext-Password := "secret-3"')

accountStore.unblock("alice", "alice-phone")
checkRow("an unblocked login is back to its password line with no Blocked attribute",
         entryOf("alice-phone").splitlines()[0] == 'alice-phone Cleartext-Password := "secret-new"'
         and "Blocked := True" not in entryOf("alice-phone"))

readBackStore = CredentialsStorage()
readBackStore.read()
tabletUser = readBackStore.users_map["alice"]["tablet"]
laptopUser = readBackStore.users_map["bob"]["laptop"]
checkRow("the users file parses back into one user for each login name",
         sorted(readBackStore.users_map.keys()) == ["alice", "bob"]
         and sorted(readBackStore.users_map["alice"].keys()) == ["phone", "tablet"]
         and sorted(readBackStore.users_map["bob"].keys()) == ["laptop"])
checkRow("a parsed user holds the password and both addresses of its entry",
         tabletUser.cleartext_password == "secret-2"
         and str(tabletUser.framed_ip_address) == "10.20.0.2"
         and str(tabletUser.framed_ipv6_address) == "fd00:20::2:0:1"
         and str(laptopUser.framed_ip_netmask) == "0.0.0.0/32"
         and str(laptopUser.dns_server_ipv6_address) == "2001:4860:4860::8888"
         and str(laptopUser.ms_primary_dns_server) == "8.8.8.8"
         and str(laptopUser.ms_secondary_dns_server) == "8.8.4.4")
checkRow("a parsed unblocked user is not blocked", tabletUser.blocked is None)
accountStore.block("alice", "alice-tablet")
readBackStore.read()
checkRow("a parsed blocked user is marked blocked and holds its password as an attribute",
         readBackStore.users_map["alice"]["tablet"].blocked is True
         and readBackStore.users_map["alice"]["tablet"].cleartext_password == "secret-2")
accountStore.unblock("alice", "alice-tablet")

import vpnmanager.domain.accounts_storage
vpnmanager.domain.accounts_storage.raddb_storage.delete("alice", "tablet")
checkRow("deleting a login removes its entry and leaves the others",
         entryOf("alice-tablet") is None
         and entryCount() == 2
         and entryOf("alice-phone") is not None
         and entryOf("bob-laptop") is not None)
CredentialsStorage().write("alice", "tablet", "secret-6", 2)
checkRow("a second storage writing one login keeps the other entries",
         entryCount() == 3
         and entryOf("alice-phone").splitlines()[0] == 'alice-phone Cleartext-Password := "secret-new"'
         and entryOf("alice-tablet").splitlines()[0] == 'alice-tablet Cleartext-Password := "secret-6"')

accountStore.block("alice", "alice-phone")
AccountsStorage.fill_stores_from_accounts()
checkRow("a rebuild from the account files gives every login the entry of its account",
         entryCount() == 3
         and entryOf("alice-tablet").splitlines()[0] == 'alice-tablet Cleartext-Password := "secret-2"'
         and entryOf("bob-laptop").splitlines()[0] == 'bob-laptop Cleartext-Password := "secret-3"')
checkRow("a rebuild carries the blocked login as a rejected entry",
         entryOf("alice-phone").splitlines()[0] == "alice-phone Auth-Type := Reject"
         and "Blocked := True" in entryOf("alice-phone"))

import subprocess


def headerOf(loginName):
    return (entryOf(loginName) or "").partition("\n")[0]


unfitSecrets = ('a"b', "a\\b", "a%b", "a\nb", "a\x7fb")
for unfitNumber, unfitSecret in enumerate(unfitSecrets):
    CredentialsStorage().write("alice", f"unfit{unfitNumber}", unfitSecret, 20 + unfitNumber)
unfitNames = [f"alice-unfit{unfitNumber}" for unfitNumber in range(len(unfitSecrets))]
checkRow("a login whose password cannot stand in the users file is rejected, and the password is not written",
         all(headerOf(name) == name + " Auth-Type := Reject" and "Cleartext-Password" not in entryOf(name) for name in unfitNames))
CredentialsStorage().write("alice", "tablet", "secret-7", 2)
CredentialsStorage().write("alice", "tablet", "secret-8", 2)
checkRow("it stays rejected through later changes, with no password of the word None",
         all(headerOf(name) == name + " Auth-Type := Reject" for name in unfitNames)
         and '"None"' not in open(os.path.join(hostRig.rootPath, "raddb", "users")).read())
checkRow("its entry keeps the addresses of the login",
         '      Framed-Ip-Address := "10.20.0.20",' in (entryOf("alice-unfit0") or "").splitlines())
CredentialsStorage().write("alice", "unfit0", "secret-fit", 20)
checkRow("a fit password written after it is accepted",
         headerOf("alice-unfit0") == 'alice-unfit0 Cleartext-Password := "secret-fit"')
with open(os.path.join(hostRig.rootPath, "raddb", "users"), "a") as usersFile:
    usersFile.write("alice-bare Auth-Type := Reject\n\n")
CredentialsStorage().write("alice", "tablet", "secret-9", 2)
checkRow("a bare rejected entry stays rejected through the next change",
         headerOf("alice-bare") == "alice-bare Auth-Type := Reject")
with open(os.path.join(hostRig.rootPath, "raddb", "users"), "rb") as usersFile:
    rootCheck = subprocess.run(["awk", "-f", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "os-commands", "mvpn-radius-users.awk")],
                               stdin=usersFile, env=dict(os.environ, LC_ALL="C"))
checkRow("the root check of the users file takes these entries", rootCheck.returncode == 0)

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
