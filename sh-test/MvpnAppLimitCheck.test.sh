#!/usr/bin/env bash
#
# The settings of a login that allow or disable the LAN, the Internet and the
# routing to other nodes, from the request to the firewall rules of the machine:
# the application, the hook commands and the firewall script, with ipfw a stand-in.
# Needs MVPN_APP_PYTHON: a Python with data/vpnmanager-app/requirements.txt.

set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
"${MVPN_APP_PYTHON:-python3}" -c 'import pydantic, jose, fastapi' 2> /dev/null || { echo 'FAIL no Python with the packages of the application: name one in MVPN_APP_PYTHON' ; exit 1 ; }
cd "$machineRoot/data/vpnmanager-app"
# no bytecode folder may appear in the application: the deploy would carry it to the host
exec env PYTHONPATH="$machineRoot/data/vpnmanager-app" PYTHONDONTWRITEBYTECODE=1 "${MVPN_APP_PYTHON:-python3}" "$machineRoot/sh-test/MvpnAppLimitCheck.py"
