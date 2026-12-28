"""The commands cron runs, as cron runs them.

Run by MvpnAppCronCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

The periodic command of data/os-commands runs as a shell script in a process with no
setting in its environment: it reads them from a settings file written like the one of the
host. Its Python and its application paths are pointed at the check's own, and the settings
file and the strongSwan session are redirected by two modules put on the path of that process.
"""

import os
import subprocess
import sys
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


from vpnmanager.domain.accounts_storage import AccountsStorage

accountStore = AccountsStorage()
accountStore.write("bob", "alice", "phone", "secret-1", "vpnhost")
accountStore.write("bob", "mary-ann", "laptop", "secret-2", "vpnhost")

appRoot = os.getcwd()
sitePath = os.path.join(hostRig.rootPath, "site")
settingsPath = os.path.join(hostRig.rootPath, "data", "service.env")
sasPath = os.path.join(hostRig.rootPath, "state", "sas.txt")
sessionLogPath = os.path.join(hostRig.rootPath, "state", "vici.log")
cliPath = os.path.join(hostRig.rootPath, "data", "vpnmanager.py")
periodicPath = os.path.join(hostRig.rootPath, "data", "vpnmanager-periodic")
os.mkdir(sitePath)

with open(os.path.join(sitePath, "sitecustomize.py"), "w") as siteFile:
    siteFile.write("import dotenv\nloadFile = dotenv.load_dotenv\n"
                   f"dotenv.load_dotenv = lambda envPath: loadFile({settingsPath!r} if envPath == '/usr/local/etc/vpnmanager/.env' else envPath)\n")
with open(os.path.join(sitePath, "vici.py"), "w") as viciFile:
    viciFile.write("import ast\n\n\nclass Session:\n    def list_sas(self):\n"
                   f"        open({sessionLogPath!r}, 'a').write('list_sas\\n')\n"
                   f"        return ast.literal_eval(open({sasPath!r}).read())\n")
with open("vpnmanager/cli/vpnmanager.py") as sourceFile, open(cliPath, "w") as cliFile:
    cliFile.write(sourceFile.read().replace("'/usr/local/vpnmanager'", repr(appRoot)))
with open("../os-commands/vpnmanager-periodic") as sourceFile, open(periodicPath, "w") as periodicFile:
    periodicFile.write(sourceFile.read()
                       .replace("/usr/local/vpnmanager_venv/bin/python3", sys.executable)
                       .replace("/usr/local/vpnmanager/vpnmanager/cli/vpnmanager.py", cliPath)
                       .replace("export PATH=", "export PATH=" + os.path.join(hostRig.rootPath, "bin") + ":"))


def writeSettings(switchValues):
    """The settings file of the host, in the form the install writes it."""
    settings = {name: value for name, value in os.environ.items() if name.startswith("MVPN_") and name != "MVPN_RIG_STATE"}
    settings.update(switchValues)
    with open(settingsPath, "w") as settingsFile:
        settingsFile.writelines(f"export {name}='{value}'\n" for name, value in settings.items())


def runPeriodic():
    for logName in (sessionLogPath,):
        if os.path.exists(logName):
            os.remove(logName)
    hostRig.forgetToolCalls()
    return subprocess.run(["/bin/sh", periodicPath], capture_output=True, text=True, env={
        "PATH": "/usr/bin:/bin", "MVPN_RIG_STATE": os.environ["MVPN_RIG_STATE"],
        "PYTHONPATH": sitePath, "PYTHONDONTWRITEBYTECODE": "1"})


def loginOf(ownerName, loginId):
    return accountStore.read(ownerName)[loginId]


def established(loginId):
    return {"sa": {"remote-eap-id": loginId.encode(), "state": b"ESTABLISHED", "established": "60"}}


with open(sasPath, "w") as sasFile:
    sasFile.write(repr([{"sa": {"remote-eap-id": b"alice-phone", "state": b"CONNECTING"}},
                        established("alice-phone"), established("mary-ann-laptop")]))
nowEpoch = int(time.time())
hostRig.showTable("wg", "latest-handshakes", f"wg-public-wg-private-1\t{nowEpoch - 3600}\nwg-public-wg-private-2\t{nowEpoch - 3600}\n")
hostRig.showTable("wg", "transfer", "wg-public-wg-private-1\t100\t200\nwg-public-wg-private-2\t5\t6\n")
hostRig.showTable("awg", "latest-handshakes", f"awg-public-awg-private-1\t{nowEpoch - 3600}\n")
hostRig.showTable("awg", "transfer", "awg-public-awg-private-1\t300\t400\n")

writeSettings({})
periodic = runPeriodic()
checkRow("the periodic command reads the settings file and ends with success", periodic.returncode == 0)
checkRow("with the bare PATH of cron it still finds the tools under /usr/local",
         "/usr/local/bin" in open("../os-commands/vpnmanager-periodic").read() and hostRig.toolCalls("wg") != [])
checkRow("an established SA gives its login an IKE login time, though another SA of it is still connecting",
         abs(loginOf("alice", "alice-phone")["last-login-swan-at"] - (nowEpoch - 60)) < 30)
checkRow("the IKE login time of a login of a hyphen owner is recorded",
         loginOf("mary-ann", "mary-ann-laptop")["last-login-swan-at"] > 0)
checkRow("the wg handshake and the traffic of an offline login are recorded, a hyphen owner's too",
         loginOf("alice", "alice-phone")["last-login-wg-at"] == nowEpoch - 3600
         and loginOf("alice", "alice-phone")["wg-total-receive"] == 100
         and loginOf("mary-ann", "mary-ann-laptop")["wg-total-sent"] == 6)
checkRow("the awg handshake and the traffic of an offline login are recorded",
         loginOf("alice", "alice-phone")["last-login-awg-at"] == nowEpoch - 3600
         and loginOf("alice", "alice-phone")["awg-total-sent"] == 400)

hostRig.breakTool("wg")
hostRig.showTable("awg", "transfer", "awg-public-awg-private-1\t301\t401\n")
periodic = runPeriodic()
checkRow("with the wg tool failing the periodic command ends with a failure that names it",
         periodic.returncode != 0 and "wg" in periodic.stderr)
checkRow("and the awg command after it still ran", loginOf("alice", "alice-phone")["awg-total-sent"] == 401)
hostRig.breakTool("wg", False)

writeSettings({"MVPN_IPSEC_ENABLED": "false", "MVPN_WG_ENABLED": "false", "MVPN_AWG_ENABLED": "false"})
periodic = runPeriodic()
checkRow("with every backend off the periodic command ends with success", periodic.returncode == 0)
checkRow("and makes no strongSwan session call and no wg or awg call",
         not os.path.exists(sessionLogPath) and hostRig.toolCalls("wg") == [] and hostRig.toolCalls("awg") == [])

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
