"""What the account store does today.

Run by MvpnAppStoreCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made: the account folder, the
RADIUS users file, the two tunnel confs and the wg and awg stand-ins.
"""

import json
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


from vpnmanager.domain.accounts_storage import AccountsStorage

accountStore = AccountsStorage()
accountStore.write("bob", "alice", "phone", "secret-1", "vpnhost")
accountStore.write("carol", "alice", "tablet", "secret-2", "vpnhost")
accountStore.write("dave", "bob", "laptop", "secret-3", "")

aliceAccounts = accountStore.read("alice")
bobAccounts = accountStore.read("bob")

checkRow("an account file is named after who created it",
         sorted(os.listdir(os.path.join(hostRig.rootPath, "accounts"))) == ["alice.account.json", "bob.account.json"])
checkRow("the account file of the first login holds its id and values",
         aliceAccounts["alice-phone"]["id"] == "alice-phone"
         and aliceAccounts["alice-phone"]["user-id"] == "bob"
         and aliceAccounts["alice-phone"]["created-by"] == "alice"
         and aliceAccounts["alice-phone"]["exit-node"] == "vpnhost"
         and aliceAccounts["alice-phone"]["ike-password"] == "secret-1"
         and aliceAccounts["alice-phone"]["wg-private"] == "wg-private-1"
         and aliceAccounts["alice-phone"]["awg-private"] == "awg-private-1")
checkRow("the account file holds every field the store keeps",
         sorted(aliceAccounts["alice-phone"].keys()) == sorted([
             "id", "user-id", "created-by", "exit-node", "ike-password", "wg-private", "awg-private",
             "created-at", "last-login-swan-at", "last-login-wg-at", "wg-total-receive", "wg-total-sent",
             "last-login-awg-at", "awg-total-receive", "awg-total-sent", "offset", "profile",
             "blocked", "blocked-at"]))
checkRow("a new login takes the next free offset",
         aliceAccounts["alice-phone"]["offset"] == 1
         and aliceAccounts["alice-tablet"]["offset"] == 2
         and bobAccounts["bob-laptop"]["offset"] == 3)
checkRow("a login starts unblocked and in the default profile",
         aliceAccounts["alice-phone"]["blocked"] is None
         and aliceAccounts["alice-phone"]["blocked-at"] is None
         and aliceAccounts["alice-phone"]["profile"] == "default")
checkRow("a login starts with no login time and no traffic",
         aliceAccounts["alice-phone"]["last-login-swan-at"] == 0
         and aliceAccounts["alice-phone"]["last-login-wg-at"] == 0
         and aliceAccounts["alice-phone"]["wg-total-receive"] == 0
         and aliceAccounts["alice-phone"]["wg-total-sent"] == 0
         and aliceAccounts["alice-phone"]["last-login-awg-at"] == 0
         and aliceAccounts["alice-phone"]["awg-total-receive"] == 0
         and aliceAccounts["alice-phone"]["awg-total-sent"] == 0)
checkRow("an empty exit node is stored as given",
         bobAccounts["bob-laptop"]["exit-node"] == "")

accountStore.write("bob", "alice", "phone", "secret-new", "vpnother")
aliceAccounts = accountStore.read("alice")
checkRow("writing an existing login keeps its offset, keys and creation time",
         aliceAccounts["alice-phone"]["offset"] == 1
         and aliceAccounts["alice-phone"]["wg-private"] == "wg-private-1"
         and aliceAccounts["alice-phone"]["awg-private"] == "awg-private-1"
         and aliceAccounts["alice-phone"]["created-at"] == json.loads(
             open(os.path.join(hostRig.rootPath, "accounts", "alice.account.json")).read())["alice-phone"]["created-at"])
checkRow("writing an existing login replaces its secret, user and exit node",
         aliceAccounts["alice-phone"]["ike-password"] == "secret-new"
         and aliceAccounts["alice-phone"]["user-id"] == "bob"
         and aliceAccounts["alice-phone"]["exit-node"] == "vpnother")

listedRows = accountStore.list_user_slugs("alice")
checkRow("a list for a user holds the logins they created, with the secret",
         [entry["swan_id"] for entry in listedRows] == ["alice-phone", "alice-tablet"]
         and [entry["swan_secret"] for entry in listedRows] == ["secret-new", "secret-2"])
checkRow("a listed login carries its user, creator, slug, exit node and keys",
         listedRows[0]["user_id"] == "bob"
         and listedRows[0]["created_by"] == "alice"
         and listedRows[0]["slug"] == "phone"
         and listedRows[0]["exit_node"] == "vpnother"
         and listedRows[0]["wg_public"] == "wg-public-wg-private-1"
         and listedRows[0]["awg_public"] == "awg-public-awg-private-1")
checkRow("a listed login carries its state, creation time, login times and traffic",
         listedRows[0]["blocked"] is None
         and isinstance(listedRows[0]["created_at"], int)
         and listedRows[0]["blocked_at"] is None
         and listedRows[0]["last_login_at"] is None
         and listedRows[0]["wg_last_login_at"] is None
         and listedRows[0]["awg_last_login_at"] is None
         and listedRows[0]["wg_total_receive"] == 0
         and listedRows[0]["wg_total_sent"] == 0
         and listedRows[0]["awg_total_receive"] == 0
         and listedRows[0]["awg_total_sent"] == 0
         and listedRows[0]["status"] == "Unknown")
checkRow("a list with no user holds every login and masks every secret",
         sorted(entry["swan_id"] for entry in accountStore.list_user_slugs()) == ["alice-phone", "alice-tablet", "bob-laptop"]
         and all(entry["swan_secret"] == "********" for entry in accountStore.list_user_slugs()))
checkRow("a list for a user by the login's user-id holds it",
         sorted(entry["swan_id"] for entry in accountStore.list_user_slugs("bob")) == ["alice-phone", "bob-laptop"])
checkRow("a list for a user by the login's owner holds it",
         [entry["swan_id"] for entry in accountStore.list_user_slugs("carol")] == ["alice-tablet"])
checkRow("a list for the user a login is for holds it",
         [entry["swan_id"] for entry in accountStore.list_user_slugs("dave")] == ["bob-laptop"])
checkRow("a list for a name that is nobody is empty",
         accountStore.list_user_slugs("nobody") == [])

accountStore.delete("alice", "alice-tablet")
checkRow("deleting a login removes it from the account file",
         sorted(accountStore.read("alice").keys()) == ["alice-phone"])
accountStore.write("erin", "alice", "watch", "secret-4", "vpnhost")
checkRow("a login written after a delete takes the freed offset",
         accountStore.read("alice")["alice-watch"]["offset"] == 2)

accountStore.set_last_login("alice", "phone", 1700000000)
accountStore.set_last_wg_login("alice", "phone", 1700000001)
accountStore.set_total_wg_transfer("alice", "phone", {"rx": 11, "tx": 22})
accountStore.set_last_awg_login("alice", "phone", 1700000002)
accountStore.set_total_awg_transfer("alice", "phone", {"rx": 33, "tx": 44})
phoneAccount = accountStore.read("alice")["alice-phone"]
checkRow("a login time is stored as an epoch second on its own field",
         phoneAccount["last-login-swan-at"] == 1700000000
         and phoneAccount["last-login-wg-at"] == 1700000001
         and phoneAccount["last-login-awg-at"] == 1700000002)
checkRow("a traffic total is stored as received and sent",
         phoneAccount["wg-total-receive"] == 11
         and phoneAccount["wg-total-sent"] == 22
         and phoneAccount["awg-total-receive"] == 33
         and phoneAccount["awg-total-sent"] == 44)
accountStore.set_last_login("alice", "absent", 1700000000)
checkRow("a login time for a login that is not there changes nothing",
         sorted(accountStore.read("alice").keys()) == ["alice-phone", "alice-watch"])

nowEpoch = 1798348465
hostRig.showTable("wg", "latest-handshakes", f"wg-public-wg-private-1\t{nowEpoch}\nwg-public-wg-private-2\t{nowEpoch - 3600}\n")
hostRig.showTable("wg", "transfer", "wg-public-wg-private-1\t100\t200\nwg-public-wg-private-2\t5\t6\n")
checkRow("the wg handshake table reads the tool's tab-separated output",
         AccountsStorage.get_wg_latest_handshake() == {"wg-public-wg-private-1": nowEpoch, "wg-public-wg-private-2": nowEpoch - 3600})
checkRow("the wg transfer table reads the tool's tab-separated output",
         AccountsStorage.get_wg_transfer() == {"wg-public-wg-private-1": {"rx": 100, "tx": 200},
                                               "wg-public-wg-private-2": {"rx": 5, "tx": 6}})
checkRow("one wg public key answers its own transfer row",
         AccountsStorage.get_wg_transfer("wg-public-wg-private-1") == {"rx": 100, "tx": 200})
hostRig.showTable("awg", "latest-handshakes", f"awg-public-awg-private-1\t{nowEpoch}\n")
hostRig.showTable("awg", "transfer", "awg-public-awg-private-1\t300\t400\n")
checkRow("the awg handshake and transfer tables read the tool's output",
         AccountsStorage.get_awg_latest_handshake() == {"awg-public-awg-private-1": nowEpoch}
         and AccountsStorage.get_awg_transfer() == {"awg-public-awg-private-1": {"rx": 300, "tx": 400}})

accountStore.block("alice", "alice-phone")
checkRow("a blocked login is marked blocked in the account file",
         accountStore.read("alice")["alice-phone"]["blocked"] is True
         and accountStore.read("alice")["alice-phone"]["blocked-at"] is None)
accountStore.unblock("alice", "alice-phone")
checkRow("an unblocked login is marked unblocked in the account file",
         accountStore.read("alice")["alice-phone"]["blocked"] is None)

accountStore.write("carol", "alice", "phone", "secret-6", "")
checkRow("a login written by the login's owner with the login's slug is the same login",
         accountStore.read("alice")["alice-phone"]["user-id"] == "carol"
         and accountStore.read("alice")["alice-phone"]["offset"] == 1)
accountStore.write("bob", "alice", "tablet", "secret-7", "")
checkRow("a slug written again after a delete takes the lowest free offset across owners",
         accountStore.read("alice")["alice-tablet"]["offset"] == 4)

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
