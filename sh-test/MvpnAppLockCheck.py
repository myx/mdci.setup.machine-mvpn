"""One lock across processes for a change of an account.

Run by MvpnAppLockCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made: its lock file is the setting
MVPN_LOCK_FILE_PATH. A second process takes the lock at that same file and holds it until
the check lets it go.
"""

import os
import subprocess
import sys
import threading
import time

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
accountStore.write("carol", "alice", "base", "secret-0", "vpnhost")
accountStore.write("dave", "alice", "second", "secret-00", "vpnhost")

HOLDER_CODE = """
import fcntl, os, sys, time
lockPath, heldPath, releasePath = sys.argv[1], sys.argv[2], sys.argv[3]
lockFile = open(lockPath, "a")
fcntl.flock(lockFile, fcntl.LOCK_EX)
open(heldPath, "w").close()
while not os.path.exists(releasePath):
    time.sleep(0.05)
fcntl.flock(lockFile, fcntl.LOCK_UN)
"""


def waitsWhileAnotherProcessHoldsLock(action, effectHappened):
    """Whether the action waited while the lock was held, then landed once it was released."""
    lockPath = getattr(vpnmanager.config, "LOCK_FILE_PATH", os.path.join(hostRig.rootPath, "data", "vpnmanager.lock"))
    heldPath = os.path.join(hostRig.rootPath, "state", "lock-held")
    releasePath = os.path.join(hostRig.rootPath, "state", "lock-release")
    for pathName in (heldPath, releasePath):
        if os.path.exists(pathName):
            os.remove(pathName)
    holder = subprocess.Popen([sys.executable, "-c", HOLDER_CODE, lockPath, heldPath, releasePath])
    try:
        waitStart = time.monotonic()
        while not os.path.exists(heldPath):
            if time.monotonic() - waitStart > 10:
                return False
            time.sleep(0.02)
        activeAction = threading.Thread(target=action, daemon=True)
        activeAction.start()
        activeAction.join(0.7)
        blockedWhileHeld = activeAction.is_alive() and not effectHappened()
        open(releasePath, "w").close()
        activeAction.join(5)
        return blockedWhileHeld and not activeAction.is_alive() and effectHappened()
    finally:
        holder.kill()
        holder.wait()


def lockPathMissing():
    """Whether a start with no lock file path setting stops and names it."""
    return "MVPN_LOCK_FILE_PATH" in subprocess.run(
        [sys.executable, "-c", "import vpnmanager.config"],
        env={name: value for name, value in os.environ.items() if name != "MVPN_LOCK_FILE_PATH"},
        capture_output=True, text=True).stderr


checkRow("a start with no lock file path setting stops and names it", lockPathMissing())

checkRow("a change of an account waits while another process holds the lock and lands once it is released",
         waitsWhileAnotherProcessHoldsLock(
             lambda: accountStore.write("bob", "alice", "locked", "secret-1", "vpnhost"),
             lambda: "alice-locked" in accountStore.read("alice")))
checkRow("a block waits for the same lock and lands once it is released",
         waitsWhileAnotherProcessHoldsLock(
             lambda: accountStore.block("alice", "alice-locked"),
             lambda: accountStore.read("alice")["alice-locked"]["blocked"] is True))
checkRow("an unblock waits for the same lock and lands once it is released",
         waitsWhileAnotherProcessHoldsLock(
             lambda: accountStore.unblock("alice", "alice-locked"),
             lambda: accountStore.read("alice")["alice-locked"]["blocked"] is None))
checkRow("a delete waits for the same lock and lands once it is released",
         waitsWhileAnotherProcessHoldsLock(
             lambda: accountStore.delete("alice", "alice-locked"),
             lambda: "alice-locked" not in accountStore.read("alice")))
usersPath = os.path.join(hostRig.rootPath, "raddb", "users")
open(usersPath, "w").write("")
checkRow("a rebuild from the account files waits for the same lock and writes the users file once it is released",
         waitsWhileAnotherProcessHoldsLock(
             lambda: AccountsStorage.fill_raddb_and_wg_from_json(),
             lambda: "alice-base" in open(usersPath).read()))

from click.testing import CliRunner
import vpnmanager.cli.vpnmanager as cliModule

accountsAtSeven = accountStore.read("alice")
accountsAtSeven["alice-base"]["offset"] = 7
accountStore.write_to_file("alice", accountsAtSeven)
checkRow("the offset rewrite command waits for the same lock and lands once it is released",
         waitsWhileAnotherProcessHoldsLock(
             lambda: CliRunner().invoke(cliModule.vpnmanager, ["rewrite-all-ip-offsets"], input="y\n"),
             lambda: accountStore.read("alice")["alice-base"]["offset"] != 7))

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
