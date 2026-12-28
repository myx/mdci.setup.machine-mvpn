"""The start of the service: no work at import of api.py, the rebuild runs at the start,
and the accepted origins are a setting.

Run by MvpnAppStartCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made.
"""

import asyncio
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

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
