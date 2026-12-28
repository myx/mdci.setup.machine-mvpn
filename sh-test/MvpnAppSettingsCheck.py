"""The settings of the manager: no tenant default, a missing one stops the start, one reader.

Run by MvpnAppSettingsCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

Every row runs against the stand-in host buildHost() made.
"""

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


SWITCHES = ("MVPN_IPSEC_ENABLED", "MVPN_WG_ENABLED", "MVPN_AWG_ENABLED", "MVPN_OPENVPN_ENABLED")


def startWith(switches, unsetNames=()):
    """The start of the service in a child process with these switches and these names unset."""
    childEnv = dict(os.environ)
    childEnv.update(switches)
    for unsetName in unsetNames:
        childEnv.pop(unsetName, None)
    return subprocess.run([sys.executable, "-c", "import vpnmanager.config"], env=childEnv,
                          capture_output=True, text=True)


ALL_OFF = {name: "false" for name in SWITCHES}
IPSEC_ON = {"MVPN_IPSEC_ENABLED": "true", "MVPN_WG_ENABLED": "false", "MVPN_AWG_ENABLED": "false",
            "MVPN_OPENVPN_ENABLED": "false"}
WG_ON = {"MVPN_IPSEC_ENABLED": "false", "MVPN_WG_ENABLED": "true", "MVPN_AWG_ENABLED": "false",
         "MVPN_OPENVPN_ENABLED": "false"}
AWG_ON = {"MVPN_IPSEC_ENABLED": "false", "MVPN_WG_ENABLED": "false", "MVPN_AWG_ENABLED": "true",
          "MVPN_OPENVPN_ENABLED": "false"}

for settingName, switches in (
        ("MVPN_SWAN_VPN_POOL_IPV4", IPSEC_ON), ("MVPN_SWAN_VPN_POOL_IPV6", IPSEC_ON),
        ("MVPN_WG_VPN_POOL_IPV4", WG_ON), ("MVPN_WG_VPN_POOL_IPV6", WG_ON),
        ("MVPN_WG_SERVER_HOST", WG_ON), ("MVPN_WG_SERVER_PRIVATE", WG_ON),
        ("MVPN_AWG_VPN_POOL_IPV4", AWG_ON), ("MVPN_AWG_VPN_POOL_IPV6", AWG_ON),
        ("MVPN_AWG_SERVER_HOST", AWG_ON), ("MVPN_AWG_SERVER_PRIVATE", AWG_ON),
        ("MVPN_AWG_JC", AWG_ON), ("MVPN_AWG_H1", AWG_ON)):
    start = startWith(switches, [settingName])
    checkRow("with its backend on, a start without " + settingName + " stops and names it",
             start.returncode != 0 and settingName in start.stderr)

start = startWith(ALL_OFF, ["MVPN_SWAN_VPN_POOL_IPV4", "MVPN_SWAN_VPN_POOL_IPV6", "MVPN_WG_VPN_POOL_IPV4",
                            "MVPN_WG_VPN_POOL_IPV6", "MVPN_WG_SERVER_HOST", "MVPN_WG_SERVER_PRIVATE",
                            "MVPN_AWG_VPN_POOL_IPV4", "MVPN_AWG_VPN_POOL_IPV6", "MVPN_AWG_SERVER_HOST",
                            "MVPN_AWG_SERVER_PRIVATE", "MVPN_AWG_JC", "MVPN_AWG_H1"])
checkRow("with every backend off a start reads no backend setting and needs none of them",
         start.returncode == 0)

with open("vpnmanager/config.py") as settingsFile:
    settingsText = settingsFile.read()
checkRow("the settings module holds no pool, host or address of another tenant",
         "2a01:4f8" not in settingsText and "swan-devel" not in settingsText and "ndm9.xyz" not in settingsText
         and "10.3.0.0" not in settingsText and "10.5.0.0" not in settingsText and "10.28.0.0" not in settingsText)
checkRow("the settings module loads the settings file itself with dotenv",
         "dotenv" in settingsText and "/usr/local/etc/vpnmanager/.env" in settingsText)

with open("../../data/os-services-rc.d/vpnmanager") as rcFile:
    rcText = rcFile.read()
with open("vpnmanager/cli/vpnmanager.py") as cliFile:
    cliText = cliFile.read()
checkRow("the service script does not source the settings file, and the commands do not load it themselves",
         "/usr/local/etc/vpnmanager/.env" not in rcText and "dotenv" not in cliText)

print(str(failCount) + " failed", file=checkOut)
sys.exit(1 if failCount else 0)
