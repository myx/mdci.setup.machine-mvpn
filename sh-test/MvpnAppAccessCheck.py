"""Who may list, create, change, block and delete a login, and what a list shows today.

Run by MvpnAppAccessCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made: the account folder, the two
tunnel confs, the wg and awg stand-ins and the strongSwan session stand-in that answers
list_sas() and records request().
"""

import asyncio
import datetime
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
from vpnmanager.domain.swan_operations import handle_swan_operations
from vpnmanager.schemas.auth import AuthPayload
from vpnmanager.schemas.swan import (SwanList, SwanListAll, SwanCreate, SwanUpdate, SwanDrop,
                                      SwanBlockLogout, SwanUnBlock, SwanSetObserver, SwanUnsetObserver,
                                      SwanWgConfig, SwanAwgConfig)

accountStore = AccountsStorage()


def askRequest(who, isAdmin, role, request, state=None):
    """The answer to one request, or the name of the exception that refused it."""
    try:
        return asyncio.new_event_loop().run_until_complete(
            handle_swan_operations(AuthPayload(username=who, is_admin=isAdmin, role=role, state=state), request.kind, request))
    except Exception as refusal:
        return type(refusal).__name__


def listedIds(answer):
    return sorted(row.swan_id for row in answer.slugs)


def kindOf(answer):
    """The answer's kind, or the name of the exception that refused it."""
    return answer if isinstance(answer, str) else answer.kind


# alice creates one login for carol and one for bob; bob creates one for dave; alice creates one for erin
accountStore.write("carol", "alice", "phone", "secret-1", "vpnhost")
accountStore.write("bob", "alice", "tablet", "secret-2", "vpnhost")
accountStore.write("dave", "bob", "laptop", "secret-3", "")

answer = askRequest("alice", False, "manager", SwanCreate(kind="swan_create", user_id="erin", slug="watch", secret="secret-4", exit_node="vpnhost"))
checkRow("a manager creates a login under their own name, for the user named, and the answer is a state",
         kindOf(answer) == "swan_state"
         and "alice-watch" in accountStore.read("alice")
         and accountStore.read("alice")["alice-watch"]["user-id"] == "erin"
         and accountStore.read("alice")["alice-watch"]["created-by"] == "alice"
         and accountStore.read("alice")["alice-watch"]["ike-password"] == "secret-4")
checkRow("a manager's create lists the login for the manager",
         "alice-watch" in listedIds(askRequest("alice", False, "manager", SwanList(kind="swan_list"))))

answer = askRequest("bob", False, None, SwanCreate(kind="swan_create", user_id="frank", slug="door", secret="secret-5", exit_node=""))
checkRow("a person with no manager role cannot create a login, and nothing is written",
         kindOf(answer) == "swan_state"
         and "bob-door" not in accountStore.read("bob")
         and "alice-bob-door" not in accountStore.read("alice"))

answer = askRequest("alice", False, "manager", SwanUpdate(kind="swan_update", user_id="carol", slug="phone", secret="secret-1b", exit_node="vpnother"))
checkRow("a manager's update changes the secret and exit node of a login they created",
         kindOf(answer) == "swan_state"
         and accountStore.read("alice")["alice-phone"]["ike-password"] == "secret-1b"
         and accountStore.read("alice")["alice-phone"]["exit-node"] == "vpnother")
answer = askRequest("bob", False, None, SwanUpdate(kind="swan_update", user_id="carol", slug="phone", secret="secret-1c", exit_node=""))
checkRow("a person with no manager role cannot change a login",
         kindOf(answer) == "swan_state"
         and accountStore.read("alice")["alice-phone"]["ike-password"] == "secret-1b")

answer = askRequest("alice", False, None, SwanList(kind="swan_list"))
checkRow("a list holds the logins the person created, with every secret masked",
         listedIds(answer) == ["alice-phone", "alice-tablet", "alice-watch"]
         and all(row.swan_secret == "********" for row in answer.slugs))
answer = askRequest("carol", False, None, SwanList(kind="swan_list"))
checkRow("a list for the user named on a login holds it, with its secret masked",
         listedIds(answer) == ["alice-phone"]
         and answer.slugs[0].swan_secret == "********")
answer = askRequest("bob", False, None, SwanList(kind="swan_list"))
checkRow("a list for a person who is both owner and user holds both kinds of login",
         listedIds(answer) == ["alice-tablet", "bob-laptop"])
answer = askRequest("erin", False, None, SwanList(kind="swan_list"))
checkRow("a list for a plain user holds the login made for them, with its secret masked",
         listedIds(answer) == ["alice-watch"]
         and answer.slugs[0].swan_secret == "********")
checkRow("a list for a name that owns no login and is on no login is empty",
         listedIds(askRequest("frank", False, None, SwanList(kind="swan_list"))) == [])

answer = askRequest("frank", True, None, SwanListAll(kind="swan_list_all"))
checkRow("an administrator's list all holds every login with every secret masked",
         listedIds(answer) == ["alice-phone", "alice-tablet", "alice-watch", "bob-laptop"]
         and all(row.swan_secret == "********" for row in answer.slugs))
checkRow("a list all by a person with no administrator right is refused",
         askRequest("alice", False, None, SwanListAll(kind="swan_list_all")) == "AuthFailed")
checkRow("in observer state a plain list answers every login for an administrator",
         listedIds(askRequest("frank", True, None, SwanList(kind="swan_list"), state="observer"))
         == ["alice-phone", "alice-tablet", "alice-watch", "bob-laptop"])
checkRow("in observer state a plain list by a person with no administrator right is refused",
         askRequest("alice", False, None, SwanList(kind="swan_list"), state="observer") == "AuthFailed")

checkRow("a person with no administrator right cannot turn observer state on",
         askRequest("alice", False, None, SwanSetObserver(kind="swan_set_observer")) == "AuthFailed")
checkRow("an administrator turning observer state on gets the state answer",
         kindOf(askRequest("frank", True, None, SwanSetObserver(kind="swan_set_observer"))) == "swan_state")
checkRow("a person with no administrator right cannot turn observer state off",
         askRequest("carol", False, None, SwanUnsetObserver(kind="swan_unset_observer"), state="observer") == "AuthFailed")
checkRow("an administrator turning observer state off gets the state answer, with their own logins alone",
         listedIds(askRequest("frank", True, None, SwanUnsetObserver(kind="swan_unset_observer"), state="observer")) == [])

hostRig.saList[:] = [
    {"sa-one": {
        "remote-eap-id": b"alice-phone",
        "uniqueid": "sa-phone",
        "state": b"ESTABLISHED",
        "established": "60",
        "remote-host": b"198.51.100.7",
        "child-sas": {"child-one": {"bytes-in": "100", "bytes-out": "200", "packets-in": "1", "packets-out": "2"}},
    }},
    {"sa-two": {
        "remote-id": b"alice-tablet",
        "uniqueid": "sa-tablet",
        "state": b"CONNECTING",
        "established": "5",
        "remote-host": b"",
    }},
]
answer = askRequest("alice", False, None, SwanList(kind="swan_list"))
byLoginId = {row.swan_id: row for row in answer.slugs}
checkRow("a list marks the login whose SA is established online, with its state, host, counters and login time",
         byLoginId["alice-phone"].status == "ESTABLISHED"
         and byLoginId["alice-phone"].is_online is True
         and byLoginId["alice-phone"].remote_host == "198.51.100.7"
         and byLoginId["alice-phone"].bytes_in == 100
         and byLoginId["alice-phone"].bytes_out == 200
         and byLoginId["alice-phone"].packets_in == 1
         and byLoginId["alice-phone"].packets_out == 2
         and isinstance(byLoginId["alice-phone"].last_login_at, int))
checkRow("a login whose SA is not established carries its state and no counter",
         byLoginId["alice-tablet"].status == "CONNECTING"
         and byLoginId["alice-tablet"].is_online is False
         and byLoginId["alice-tablet"].remote_host is None
         and byLoginId["alice-tablet"].bytes_in is None)

hostRig.requestList[:] = []
answer = askRequest("alice", False, None, SwanBlockLogout(kind="swan_block_logout", id="alice-phone"))
checkRow("a login's creator blocks it and its SA is terminated",
         kindOf(answer) == "swan_state"
         and accountStore.read("alice")["alice-phone"]["blocked"] is True
         and hostRig.requestList == [("terminate", {"ike-id": "sa-phone", "force": True})])
accountStore.unblock("alice", "alice-phone")
hostRig.requestList[:] = []
answer = askRequest("carol", False, None, SwanBlockLogout(kind="swan_block_logout", id="alice-phone"))
checkRow("the user named on a login may block it and its SA is terminated",
         kindOf(answer) == "swan_state"
         and accountStore.read("alice")["alice-phone"]["blocked"] is True
         and hostRig.requestList == [("terminate", {"ike-id": "sa-phone", "force": True})])
accountStore.unblock("alice", "alice-phone")
hostRig.requestList[:] = []
answer = askRequest("frank", False, None, SwanBlockLogout(kind="swan_block_logout", id="alice-phone"))
checkRow("a person with no tie to a login is refused a block, the login stays unblocked and no SA is terminated",
         answer == "AuthFailed"
         and accountStore.read("alice")["alice-phone"]["blocked"] is None
         and hostRig.requestList == [])
hostRig.requestList[:] = []
answer = askRequest("dave", True, None, SwanBlockLogout(kind="swan_block_logout", id="alice-tablet"))
checkRow("an administrator with no tie may block a login of another owner and its SA is terminated",
         kindOf(answer) == "swan_state"
         and accountStore.read("alice")["alice-tablet"]["blocked"] is True
         and hostRig.requestList == [("terminate", {"ike-id": "sa-tablet", "force": True})])
answer = askRequest("dave", True, None, SwanUnBlock(kind="swan_unblock", id="alice-tablet"))
checkRow("an administrator with no tie may unblock a login of another owner",
         kindOf(answer) == "swan_state"
         and accountStore.read("alice")["alice-tablet"]["blocked"] is None)
checkRow("the user named on a login may unblock it",
         kindOf(askRequest("carol", False, None, SwanUnBlock(kind="swan_unblock", id="alice-phone"))) == "swan_state")
checkRow("a person with no tie to a login is refused an unblock",
         askRequest("frank", False, None, SwanUnBlock(kind="swan_unblock", id="alice-phone")) == "AuthFailed")

answer = askRequest("alice", False, None, SwanWgConfig(kind="swan_wg_config", id="alice-phone"))
checkRow("a login's creator gets its wg profile",
         kindOf(answer) == "swan_wg_config"
         and "Address = 10.21.0.1/32" in answer.config
         and "PublicKey = wg-public-wg-server-key" in answer.config
         and answer.username == "alice")
answer = askRequest("carol", False, None, SwanWgConfig(kind="swan_wg_config", id="alice-phone"))
checkRow("the user named on a login gets its wg profile and the answer names the asker",
         kindOf(answer) == "swan_wg_config"
         and answer.config == askRequest("alice", False, None, SwanWgConfig(kind="swan_wg_config", id="alice-phone")).config
         and answer.username == "carol")
checkRow("a person with no tie to a login is refused its wg profile",
         askRequest("frank", False, None, SwanWgConfig(kind="swan_wg_config", id="alice-phone")) == "AuthFailed")
checkRow("an administrator with no tie gets no override on a wg profile",
         askRequest("dave", True, None, SwanWgConfig(kind="swan_wg_config", id="alice-tablet")) == "AuthFailed")
answer = askRequest("alice", False, None, SwanAwgConfig(kind="swan_awg_config", id="alice-phone"))
checkRow("a login's creator gets its awg profile",
         kindOf(answer) == "swan_awg_config" and answer.username == "alice"
         and "Address = 10.22.0.1/32" in answer.config
         and "Jc = 11" in answer.config)
checkRow("an administrator with no tie gets no override on an awg profile",
         askRequest("dave", True, None, SwanAwgConfig(kind="swan_awg_config", id="alice-tablet")) == "AuthFailed")
checkRow("a person with no tie to a login is refused its awg profile",
         askRequest("frank", False, None, SwanAwgConfig(kind="swan_awg_config", id="alice-phone")) == "AuthFailed")

answer = askRequest("alice", False, None, SwanDrop(kind="swan_delete", id="alice-tablet"))
checkRow("a login's creator deletes it and the answer is a state",
         kindOf(answer) == "swan_state"
         and "alice-tablet" not in accountStore.read("alice"))
checkRow("a person with no tie to a login cannot delete it",
         askRequest("frank", False, None, SwanDrop(kind="swan_delete", id="alice-watch")) == "AuthFailed"
         and "alice-watch" in accountStore.read("alice"))
answer = askRequest("dave", True, None, SwanDrop(kind="swan_delete", id="alice-watch"))
checkRow("an administrator with no tie deletes a login of another owner",
         kindOf(answer) == "swan_state"
         and "alice-watch" not in accountStore.read("alice"))

now = int(datetime.datetime.now().timestamp())
hostRig.showTable("wg", "latest-handshakes", f"wg-public-wg-private-1\t{now}\nwg-public-wg-private-2\t{now - 3600}\n")
hostRig.showTable("wg", "transfer", "wg-public-wg-private-1\t100\t200\nwg-public-wg-private-2\t5\t6\n")
hostRig.showTable("awg", "latest-handshakes", f"awg-public-awg-private-1\t{now}\n")
hostRig.showTable("awg", "transfer", "awg-public-awg-private-1\t300\t400\n")
answer = askRequest("alice", False, None, SwanList(kind="swan_list"))
recentPhone = {row.swan_id: row for row in answer.slugs}["alice-phone"]
checkRow("a list marks a login online in wg when its handshake is inside the handshake window",
         recentPhone.wg_is_online is True
         and recentPhone.wg_last_login_at == now
         and recentPhone.wg_bytes_in == 100
         and recentPhone.wg_bytes_out == 200)
checkRow("a list marks a login online in awg when its handshake is inside the handshake window",
         recentPhone.awg_is_online is True
         and recentPhone.awg_last_login_at == now
         and recentPhone.awg_bytes_in == 300
         and recentPhone.awg_bytes_out == 400)
hostRig.breakTool("wg")
answer = askRequest("alice", False, None, SwanList(kind="swan_list"))
checkRow("with the wg tool failing a list is still answered, and still carries the awg state",
         kindOf(answer) == "swan_state"
         and {row.swan_id: row for row in answer.slugs}["alice-phone"].awg_is_online is True)
hostRig.breakTool("wg", False)

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
