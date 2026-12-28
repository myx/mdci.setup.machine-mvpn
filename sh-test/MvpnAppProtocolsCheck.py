"""The server names the four protocols the portal reads at sign-in.

Run by MvpnAppProtocolsCheck.test.sh from data/vpnmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

The flags come from the four backend switches of the service environment, which the install
writes from the protocol switches of the instance project.

The sign-in answer is built in api.py. The schema and the settings are checked by running
them, and the line of api.py by reading it.
"""

import ast
import importlib
import os
import sys

failCount = 0

# the settings every start of the application needs, with no default
os.environ.update({"MVPN_ACCOUNTS_STORAGE_PATH": "/nonexistent-accounts", "MVPN_JWKS_PATH": "/nonexistent-jwks.json",
                   "MVPN_LOCK_FILE_PATH": "/nonexistent.lock",
                   "MVPN_SWAN_CLUSTER_CONFIG_PATH": "/nonexistent-cluster.conf", "MVPN_OS_RELATED_DIR_PATH": "/nonexistent-data",
                   "MVPN_OS_CONFIGS_HOOK_COMMAND": "/bin/true", "MVPN_CREDENTIALS_EXPORT_PATH": "/nonexistent-users",
                   "MVPN_CORS_ORIGINS": "https://portal.example.test",
                   "MVPN_WG_CONFIG_PATH": "/nonexistent-wg0.conf", "MVPN_WG_SERVER_PRIVATE": "wg-server-key",
                   "MVPN_WG_SERVER_HOST": "vpn.example.test", "MVPN_WG_SERVER_PORT": "40127",
                   "MVPN_WG_VPN_POOL_IPV4": "10.21.0.0/16", "MVPN_WG_VPN_POOL_IPV6": "fd00:21::/80",
                   "MVPN_SWAN_VPN_POOL_IPV4": "10.20.0.0/16", "MVPN_SWAN_VPN_POOL_IPV6": "fd00:20::/80",
                   "MVPN_AWG_CONFIG_PATH": "/nonexistent-awg0.conf", "MVPN_AWG_SERVER_PRIVATE": "awg-server-key",
                   "MVPN_AWG_SERVER_HOST": "vpn.example.test", "MVPN_AWG_SERVER_PORT": "40128",
                   "MVPN_AWG_VPN_POOL_IPV4": "10.22.0.0/16", "MVPN_AWG_VPN_POOL_IPV6": "fd00:22::/80",
                   "MVPN_AWG_JC": "11", "MVPN_AWG_JMIN": "22", "MVPN_AWG_JMAX": "33", "MVPN_AWG_S1": "44",
                   "MVPN_AWG_S2": "55", "MVPN_AWG_H1": "66", "MVPN_AWG_H2": "77", "MVPN_AWG_H3": "88",
                   "MVPN_AWG_H4": "99",
                   "MVPN_OPENVPN_SERVER_HOST": "vpn.example.test", "MVPN_OPENVPN_UDP_PORT": "1194",
                   "MVPN_OPENVPN_TCP_PORT": "8443", "MVPN_OPENVPN_CA_PATH": "/nonexistent-ca.crt",
                   "MVPN_OPENVPN_TLS_CRYPT_PATH": "/nonexistent-tc.key",
                   "MVPN_OPENVPN_UDP_CCD_PATH": "/nonexistent-ccd-udp", "MVPN_OPENVPN_TCP_CCD_PATH": "/nonexistent-ccd-tcp",
                   "MVPN_OPENVPN_UDP_MANAGEMENT_PATH": "/nonexistent-udp.sock",
                   "MVPN_OPENVPN_TCP_MANAGEMENT_PATH": "/nonexistent-tcp.sock",
                   "MVPN_OPENVPN_UDP_VPN_POOL_IPV4": "10.23.0.0/16", "MVPN_OPENVPN_UDP_VPN_POOL_IPV6": "fd00:23::/80",
                   "MVPN_OPENVPN_TCP_VPN_POOL_IPV4": "10.24.0.0/16", "MVPN_OPENVPN_TCP_VPN_POOL_IPV6": "fd00:24::/80"})


def checkRow(rowTitle, rowHolds):
    global failCount
    print(("ok   " if rowHolds else "FAIL ") + rowTitle)
    failCount += 0 if rowHolds else 1


def settingsWith(ipsecValue, wgValue, awgValue, ovpnValue):
    """The settings module as a server reads it with these four switches in the environment."""
    os.environ.update({"MVPN_IPSEC_ENABLED": ipsecValue, "MVPN_WG_ENABLED": wgValue,
                       "MVPN_AWG_ENABLED": awgValue, "MVPN_OPENVPN_ENABLED": ovpnValue})
    import vpnmanager.config
    return importlib.reload(vpnmanager.config)


def flagsOf(settings):
    return (getattr(settings, "IPSEC_ENABLED", "absent"), getattr(settings, "WG_ENABLED", "absent"),
            getattr(settings, "AWG_ENABLED", "absent"), getattr(settings, "OVPN_ENABLED", "absent"))


checkRow("the four flags follow the four backend switches",
         flagsOf(settingsWith("true", "true", "false", "false")) == (True, True, False, False))
checkRow("a server with every backend on reports all four",
         flagsOf(settingsWith("true", "true", "true", "true")) == (True, True, True, True))
checkRow("a server with every backend off reports all four off",
         flagsOf(settingsWith("false", "false", "false", "false")) == (False, False, False, False))
checkRow("IPsec alone turns IPsec on and the other three off",
         flagsOf(settingsWith("true", "false", "false", "false")) == (True, False, False, False))
checkRow("OpenVPN alone turns OpenVPN on and the other three off",
         flagsOf(settingsWith("false", "false", "false", "true")) == (False, False, False, True))
checkRow("no protocols setting is read any more",
         "PROTOCOL_NAMES" not in vars(settingsWith("true", "true", "false", "false")))


def answerOf(**answerFields):
    """The sign-in answer as it is sent, or the reason it could not be built."""
    try:
        from vpnmanager.schemas.auth import AuthSuccess
        return AuthSuccess(**answerFields).dict()
    except Exception as buildError:
        return repr(buildError)


flagsAll = {"ipsec_enabled": True, "wg_enabled": True, "awg_enabled": True, "ovpn_enabled": True}
flagsNone = {"ipsec_enabled": False, "wg_enabled": False, "awg_enabled": False, "ovpn_enabled": False}

checkRow("the sign-in answer carries the four protocol flags it is given",
         answerOf(username="one", tinc_hosts=[], **flagsAll)
         == {"kind": "auth_success", "username": "one", "tinc_hosts": [],
             "ipsec_enabled": True, "wg_enabled": True, "awg_enabled": True, "ovpn_enabled": True})
checkRow("the answer carries every flag as a value, false included, and no protocols key",
         answerOf(username="one", tinc_hosts=["two"], **flagsNone)
         == {"kind": "auth_success", "username": "one", "tinc_hosts": ["two"],
             "ipsec_enabled": False, "wg_enabled": False, "awg_enabled": False, "ovpn_enabled": False})
checkRow("an answer built the old way, with no flags named, is still built with the four flags off",
         answerOf(username="one", tinc_hosts=[])
         == {"kind": "auth_success", "username": "one", "tinc_hosts": [],
             "ipsec_enabled": False, "wg_enabled": False, "awg_enabled": False, "ovpn_enabled": False})
from vpnmanager.schemas.auth import AuthSuccess
checkRow("the sign-in answer holds the four flags and no protocols field",
         sorted(AuthSuccess.__fields__) == ["awg_enabled", "ipsec_enabled", "kind", "ovpn_enabled", "tinc_hosts", "username", "wg_enabled"])

with open("vpnmanager/api/api.py") as apiFile:
    apiTree = ast.parse(apiFile.read())
answerCalls = [callNode for callNode in ast.walk(apiTree)
               if isinstance(callNode, ast.Call) and getattr(callNode.func, "id", "") == "AuthSuccess"]
checkRow("api.py builds the sign-in answer in one place", len(answerCalls) == 1)
answerWords = {wordNode.arg: ast.unparse(wordNode.value) for callNode in answerCalls for wordNode in callNode.keywords}
checkRow("it fills the four flags from the settings",
         answerWords.get("ipsec_enabled") == "vpnmanager.config.IPSEC_ENABLED"
         and answerWords.get("wg_enabled") == "vpnmanager.config.WG_ENABLED"
         and answerWords.get("awg_enabled") == "vpnmanager.config.AWG_ENABLED"
         and answerWords.get("ovpn_enabled") == "vpnmanager.config.OVPN_ENABLED")
checkRow("it still fills the name and the mesh hosts as before, and no protocols key",
         answerWords.get("username") == "current_user.username"
         and answerWords.get("tinc_hosts") == "os_config_service.get_tinc_hosts()"
         and "protocols" not in answerWords)
sentCalls = [callNode for callNode in ast.walk(apiTree)
             if isinstance(callNode, ast.Call) and getattr(callNode.func, "attr", "") == "dict"
             and callNode.func.value in answerCalls]
checkRow("it sends the answer whole, with no exclude_none",
         len(sentCalls) == 1 and sentCalls[0].keywords == [] and sentCalls[0].args == [])

print(str(failCount) + " failed")
sys.exit(1 if failCount else 0)
