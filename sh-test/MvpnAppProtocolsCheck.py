"""The server names its protocols at sign-in.

Run by MvpnAppProtocolsCheck.test.sh from data/swanmanager-app, with a Python that holds
the packages of the application. It takes no argument and prints one line a row, ok or FAIL,
then the count of failed rows, which is also its exit status.

The sign-in answer is built in api.py, which reads host files when it is imported. So the
schema and the settings are checked by running them, and the line of api.py by reading it.
"""

import ast
import importlib
import os
import sys

failCount = 0


def checkRow(rowTitle, rowHolds):
    global failCount
    print(("ok   " if rowHolds else "FAIL ") + rowTitle)
    failCount += 0 if rowHolds else 1


def settingsWith(protocolsValue):
    """The settings module as a server reads it with SWANMANAGER_PROTOCOLS set to the value, or unset for None."""
    os.environ.pop("SWANMANAGER_PROTOCOLS", None)
    if protocolsValue is not None:
        os.environ["SWANMANAGER_PROTOCOLS"] = protocolsValue
    import swanmanager.config
    return importlib.reload(swanmanager.config)


from swanmanager.schemas.auth import AuthSuccess

checkRow("with no protocols in the environment the settings hold none",
         getattr(settingsWith(None), "PROTOCOLS", "absent") == [])
checkRow("the settings hold the protocols of the environment, in its order",
         getattr(settingsWith("ikev2 wireguard amneziawg"), "PROTOCOLS", "absent") == ["ikev2", "wireguard", "amneziawg"])
checkRow("spaces around and between the names change nothing",
         getattr(settingsWith("  ikev2   wireguard "), "PROTOCOLS", "absent") == ["ikev2", "wireguard"])
checkRow("an empty value holds none",
         getattr(settingsWith(""), "PROTOCOLS", "absent") == [])


def answerOf(**answerFields):
    """The sign-in answer as it is sent, or the reason it could not be built."""
    try:
        return AuthSuccess(**answerFields).dict(exclude_none=True)
    except Exception as buildError:
        return repr(buildError)


checkRow("the sign-in answer carries the protocols it is given",
         answerOf(username="one", tinc_hosts=[], awg_enabled=True, protocols=["ikev2", "wireguard"])
         == {"kind": "auth_success", "username": "one", "tinc_hosts": [], "awg_enabled": True, "protocols": ["ikev2", "wireguard"]})
checkRow("with no protocols the answer is the answer the server always gave, with no new key",
         answerOf(username="one", tinc_hosts=["two"], awg_enabled=False, protocols=None)
         == {"kind": "auth_success", "username": "one", "tinc_hosts": ["two"], "awg_enabled": False})
checkRow("an answer built the old way, with no protocols named, is still built",
         answerOf(username="one", tinc_hosts=[])
         == {"kind": "auth_success", "username": "one", "tinc_hosts": [], "awg_enabled": False})

with open("swanmanager/api/api.py") as apiFile:
    apiTree = ast.parse(apiFile.read())
answerCalls = [callNode for callNode in ast.walk(apiTree)
               if isinstance(callNode, ast.Call) and getattr(callNode.func, "id", "") == "AuthSuccess"]
checkRow("api.py builds the sign-in answer in one place", len(answerCalls) == 1)
answerWords = {wordNode.arg: ast.unparse(wordNode.value) for callNode in answerCalls for wordNode in callNode.keywords}
checkRow("it fills protocols from the settings, and none where the settings hold none",
         answerWords.get("protocols") == "swanmanager.config.PROTOCOLS or None")
checkRow("it still fills the name, the mesh hosts and the AmneziaWG word as before",
         answerWords.get("username") == "current_user.username"
         and answerWords.get("tinc_hosts") == "os_config_service.get_tinc_hosts()"
         and answerWords.get("awg_enabled") == "swanmanager.config.AWG_ENABLED")
sentCalls = [callNode for callNode in ast.walk(apiTree)
             if isinstance(callNode, ast.Call) and getattr(callNode.func, "attr", "") == "dict"
             and callNode.func.value in answerCalls]
checkRow("it sends the answer with no key that holds nothing",
         len(sentCalls) == 1 and [ast.unparse(wordNode) for wordNode in sentCalls[0].keywords] == ["exclude_none=True"])

print(str(failCount) + " failed")
sys.exit(1 if failCount else 0)
