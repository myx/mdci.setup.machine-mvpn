"""The stand-in host for the application checks.

buildHost() makes a folder in the system temp folder, fills it with the folders and confs
the application reads, writes stand-ins for wg, awg, sudo, the hook command and
the strongSwan session, and points the MVPN_ settings at it. Call it
before the first import of vpnmanager, once to a check process. The stand-ins
need /bin/sh, and the host's own wg, awg and sudo are never run.
"""

import atexit
import json
import os
import shutil
import sys
import tempfile
import types

# the ES256 key pair of the stand-in portal alone: its JWK is in the instance JWKS file, and the check signs with the private half
INSTANCE_KID = "rig-portal-key"
INSTANCE_PRIVATE_HEX = "01" * 32
INSTANCE_JWK = {
    "kty": "EC", "crv": "P-256", "kid": INSTANCE_KID, "use": "sig", "alg": "ES256",
    "x": "b_A7lJJBzh2t1DUZ5pYOCoW0GmmgXDKBA6orzhWUyhY",
    "y": "PE91OlW_AdxT9sCwx-7ni0DG_30lqW4igrmJzvccFEo",
}

WG_CONF = (
    "[Interface]\nAddress = 10.21.255.254/16, fd00:21::/80\nPrivateKey = wg-server-key\n"
    "ListenPort = 40127\nTable = off\n"
)

AWG_CONF = (
    "[Interface]\nPrivateKey = awg-server-key\nListenPort = 40128\n"
    "Address = 10.22.255.254/16, fd00:22::/80\nTable = off\n"
    "Jc = 11\nJmin = 22\nJmax = 33\nS1 = 44\nS2 = 55\nH1 = 66\nH2 = 77\nH3 = 88\nH4 = 99\n"
)

CLUSTER_CONF = {
    "tinc": {
        "vpnhost": {"ip": "10.30.0.2", "ip6": "fd00:30::2", "subnet": "10.30.0.0/16", "subnet6": "fd00:30::/80", "key": "vpnhost-key"},
        "vpnother": {"ip": "10.30.0.3", "ip6": "fd00:30::3", "subnet": "10.30.0.0/16", "subnet6": "fd00:30::/80", "key": "vpnother-key"},
    }
}

TOOL_STANDIN = """#!/bin/sh
# Stand-in for wg and awg: fixed keys, and the tables a check sets in the state folder.
toolName="${0##*/}"
echo "$*" >> "$MVPN_RIG_STATE/$toolName-calls.log"
case "$1" in
genkey)
	keyCount=0
	[ -f "$MVPN_RIG_STATE/$toolName-genkey-count" ] && keyCount="$( cat "$MVPN_RIG_STATE/$toolName-genkey-count" )"
	keyCount=$(( keyCount + 1 ))
	echo "$keyCount" > "$MVPN_RIG_STATE/$toolName-genkey-count"
	echo "$toolName-private-$keyCount"
	;;
pubkey)
	privateKey="$( cat )"
	[ -n "$privateKey" ] || exit 1
	echo "$toolName-public-$privateKey"
	;;
show)
	[ ! -f "$MVPN_RIG_STATE/$toolName-broken" ] || { echo "$toolName: cannot read the interface" >&2 ; exit 1 ; }
	[ ! -f "$MVPN_RIG_STATE/$toolName-$3" ] || cat "$MVPN_RIG_STATE/$toolName-$3"
	;;
*)
	exit 2
	;;
esac
"""

SUDO_STANDIN = """#!/bin/sh
# Stand-in for sudo: records the arguments and runs nothing.
echo "$*" >> "$MVPN_RIG_STATE/sudo.log"
[ ! -f "$MVPN_RIG_STATE/sudo-broken" ] || exit 1
"""

HOOK_STANDIN = """#!/bin/sh
# Stand-in for the host hook: records each run.
echo hook >> "$MVPN_RIG_STATE/hook.log"
"""


class Rig:
    """The stand-in host buildHost() made: its folder, its SAs and the requests made on them."""

    def __init__(self, rootPath):
        self.rootPath = rootPath
        self.saList = []
        self.requestList = []
        self.saCallCount = 0

    def showTable(self, toolName, tableName, rowsText):
        """Sets what `wg show wg0 <table>` or `awg show awg0 <table>` prints."""
        with open(os.path.join(self.rootPath, "state", f"{toolName}-{tableName}"), "w") as tableFile:
            tableFile.write(rowsText)

    def breakTool(self, toolName, isBroken=True):
        """Makes every `wg show` or `awg show` fail, or work again."""
        brokenPath = os.path.join(self.rootPath, "state", f"{toolName}-broken")
        if isBroken:
            open(brokenPath, "w").close()
        else:
            os.remove(brokenPath)

    def sudoCalls(self):
        """The arguments of every sudo call the application made, one line each."""
        sudoPath = os.path.join(self.rootPath, "state", "sudo.log")
        if not os.path.exists(sudoPath):
            return []
        with open(sudoPath) as sudoFile:
            return sudoFile.read().splitlines()

    def toolCalls(self, toolName):
        """The arguments of every call the application made to wg or awg, one line each."""
        callPath = os.path.join(self.rootPath, "state", f"{toolName}-calls.log")
        if not os.path.exists(callPath):
            return []
        with open(callPath) as callFile:
            return callFile.read().splitlines()

    def forgetToolCalls(self):
        """Clears the recorded wg and awg calls and the count of vici list_sas calls."""
        for toolName in ("wg", "awg"):
            callPath = os.path.join(self.rootPath, "state", f"{toolName}-calls.log")
            if os.path.exists(callPath):
                os.remove(callPath)
        self.saCallCount = 0


def buildHost(switches=None):
    """Returns the rig of a fresh stand-in host, with the application settings in the environment, `switches` over them."""
    rootPath = tempfile.mkdtemp(prefix="MvpnAppRig-")
    atexit.register(shutil.rmtree, rootPath, ignore_errors=True)
    for folderName in ("accounts", "wireguard", "amnezia", "raddb", "data", "bin", "state"):
        os.mkdir(os.path.join(rootPath, folderName))
    with open(os.path.join(rootPath, "wireguard", "wg0.conf"), "w") as confFile:
        confFile.write(WG_CONF)
    with open(os.path.join(rootPath, "amnezia", "awg0.conf"), "w") as confFile:
        confFile.write(AWG_CONF)
    with open(os.path.join(rootPath, "raddb", "users"), "w") as usersFile:
        usersFile.write("")
    with open(os.path.join(rootPath, "data", "swan-cluster.conf"), "w") as clusterFile:
        json.dump(CLUSTER_CONF, clusterFile)
    with open(os.path.join(rootPath, "data", "jwks.json"), "w") as jwksFile:
        json.dump({"keys": [INSTANCE_JWK]}, jwksFile)
    # OpenVPN settings and material stand on every rigged host: a check turns the backend on by its switch
    for folderName in ("openvpn", "openvpn/ccd-udp", "openvpn/ccd-tcp"):
        os.mkdir(os.path.join(rootPath, folderName))
    with open(os.path.join(rootPath, "openvpn", "ca.crt"), "w") as caFile:
        caFile.write("-----BEGIN CERTIFICATE-----\nstand-in\n-----END CERTIFICATE-----\n")
    with open(os.path.join(rootPath, "openvpn", "tls-crypt.key"), "w") as keyFile:
        keyFile.write("-----BEGIN OpenVPN Static key V1-----\nstand-in\n-----END OpenVPN Static key V1-----\n")
    os.environ.update({
        "MVPN_OPENVPN_SERVER_HOST": "vpn.example.test",
        "MVPN_OPENVPN_UDP_PORT": "1194",
        "MVPN_OPENVPN_TCP_PORT": "8443",
        "MVPN_OPENVPN_CA_PATH": os.path.join(rootPath, "openvpn", "ca.crt"),
        "MVPN_OPENVPN_TLS_CRYPT_PATH": os.path.join(rootPath, "openvpn", "tls-crypt.key"),
        "MVPN_OPENVPN_UDP_CCD_PATH": os.path.join(rootPath, "openvpn", "ccd-udp"),
        "MVPN_OPENVPN_TCP_CCD_PATH": os.path.join(rootPath, "openvpn", "ccd-tcp"),
        "MVPN_OPENVPN_UDP_MANAGEMENT_PATH": os.path.join(rootPath, "openvpn", "u.sock"),
        "MVPN_OPENVPN_TCP_MANAGEMENT_PATH": os.path.join(rootPath, "openvpn", "t.sock"),
        "MVPN_OPENVPN_UDP_VPN_POOL_IPV4": "10.23.0.0/16",
        "MVPN_OPENVPN_UDP_VPN_POOL_IPV6": "fd00:23::/80",
        "MVPN_OPENVPN_TCP_VPN_POOL_IPV4": "10.24.0.0/16",
        "MVPN_OPENVPN_TCP_VPN_POOL_IPV6": "fd00:24::/80",
    })
    for standInName, standInText in (("wg", TOOL_STANDIN), ("awg", TOOL_STANDIN), ("sudo", SUDO_STANDIN), ("mvpn-hook", HOOK_STANDIN)):
        standInPath = os.path.join(rootPath, "bin", standInName)
        with open(standInPath, "w") as standInFile:
            standInFile.write(standInText)
        os.chmod(standInPath, 0o755)
    os.environ.update({
        "PATH": os.path.join(rootPath, "bin") + ":" + os.environ.get("PATH", "/usr/bin:/bin"),
        "MVPN_RIG_STATE": os.path.join(rootPath, "state"),
        "MVPN_ACCOUNTS_STORAGE_PATH": os.path.join(rootPath, "accounts"),
        "MVPN_CREDENTIALS_EXPORT_PATH": os.path.join(rootPath, "raddb", "users"),
        "MVPN_WG_CONFIG_PATH": os.path.join(rootPath, "wireguard", "wg0.conf"),
        "MVPN_AWG_CONFIG_PATH": os.path.join(rootPath, "amnezia", "awg0.conf"),
        "MVPN_OS_RELATED_DIR_PATH": os.path.join(rootPath, "data"),
        "MVPN_SWAN_CLUSTER_CONFIG_PATH": os.path.join(rootPath, "data", "swan-cluster.conf"),
        "MVPN_OS_CONFIGS_HOOK_COMMAND": os.path.join(rootPath, "bin", "mvpn-hook"),
        "MVPN_JWKS_PATH": os.path.join(rootPath, "data", "jwks.json"),
        "MVPN_CORS_ORIGINS": "https://portal.example.test",
        "MVPN_LOCK_FILE_PATH": os.path.join(rootPath, "data", "vpnmanager.lock"),
        "MVPN_IPSEC_ENABLED": "true",
        "MVPN_WG_ENABLED": "true",
        "MVPN_AWG_ENABLED": "true",
        "MVPN_OPENVPN_ENABLED": "false",
        "MVPN_WG_SERVER_PRIVATE": "wg-server-key",
        "MVPN_WG_SERVER_HOST": "vpn.example.test",
        "MVPN_WG_SERVER_PORT": "40127",
        "MVPN_AWG_SERVER_PRIVATE": "awg-server-key",
        "MVPN_AWG_SERVER_HOST": "vpn.example.test",
        "MVPN_AWG_SERVER_PORT": "40128",
        "MVPN_SWAN_VPN_POOL_IPV4": "10.20.0.0/16",
        "MVPN_SWAN_VPN_POOL_IPV6": "fd00:20::/80",
        "MVPN_WG_VPN_POOL_IPV4": "10.21.0.0/16",
        "MVPN_WG_VPN_POOL_IPV6": "fd00:21::/80",
        "MVPN_AWG_VPN_POOL_IPV4": "10.22.0.0/16",
        "MVPN_AWG_VPN_POOL_IPV6": "fd00:22::/80",
        "MVPN_AWG_JC": "11",
        "MVPN_AWG_JMIN": "22",
        "MVPN_AWG_JMAX": "33",
        "MVPN_AWG_S1": "44",
        "MVPN_AWG_S2": "55",
        "MVPN_AWG_H1": "66",
        "MVPN_AWG_H2": "77",
        "MVPN_AWG_H3": "88",
        "MVPN_AWG_H4": "99",
    })
    os.environ.update(switches or {})
    hostRig = Rig(rootPath)

    class Session:
        def list_sas(self):
            hostRig.saCallCount += 1
            return hostRig.saList

        def request(self, operationName, payload):
            hostRig.requestList.append((operationName, payload))

    viciModule = types.ModuleType("vici")
    viciModule.Session = Session
    sys.modules["vici"] = viciModule
    from vpnmanager.domain.os_config_service import OsConfigService
    OsConfigService._hostname = "vpnhost"
    return hostRig
