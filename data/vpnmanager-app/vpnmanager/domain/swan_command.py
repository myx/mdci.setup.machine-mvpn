"""The strongSwan session of a service that has no access to the charon socket: the two calls it makes,
through sudo and the command the setting names. It gives what a vici session gives."""

import json
import subprocess

import vpnmanager.config


def viciValue(value):
    if isinstance(value, dict):
        return {name: viciValue(part) for name, part in value.items()}
    if isinstance(value, list):
        return [viciValue(part) for part in value]
    return value.encode() if isinstance(value, str) else value


class SwanCommandSession:
    def list_sas(self):
        listed = json.loads(subprocess.check_output(['sudo', vpnmanager.config.SWAN_COMMAND, 'list'], text=True))
        return [viciValue(sa) for sa in listed]

    def request(self, operation, payload):
        number = payload['ike-id']
        subprocess.run(['sudo', vpnmanager.config.SWAN_COMMAND, operation,
                        number.decode() if isinstance(number, bytes) else str(number)], check=True)
