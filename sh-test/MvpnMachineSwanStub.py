# Runs mvpn-swan with a stand-in for vici: takes the command file and its arguments, and prints
# what the command prints, plus one line for each request it sends.
import runpy
import sys
import types


class Session:
    def list_sas(self):
        return [{"ike": {"uniqueid": b"7", "remote-eap-id": b"alice-phone", "child-sas": {"net-1": {"bytes-in": b"5"}}, "local-vips": [b"10.0.0.1"]}}]

    def request(self, requestName, requestPayload):
        print(requestName, requestPayload["ike-id"], requestPayload["force"])


sys.modules["vici"] = types.SimpleNamespace(Session=Session)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
