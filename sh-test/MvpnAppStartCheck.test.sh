#!/usr/bin/env bash
#
# The start of the service: importing api.py does no host work, the rebuild of the
# backend files runs at the start, and the origins the service accepts come from a
# setting. The rows are in MvpnAppStartCheck.py, which runs against the stand-in host
# MvpnAppRig.py builds. It needs a Python that holds the packages of
# data/vpnmanager-app/requirements.txt: name it in MVPN_APP_PYTHON.

set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
"${MVPN_APP_PYTHON:-python3}" -c 'import pydantic, jose, fastapi' 2> /dev/null || { echo 'FAIL no Python with the packages of the application: name one in MVPN_APP_PYTHON' ; exit 1 ; }
cd "$machineRoot/data/vpnmanager-app"
# no bytecode folder may appear in the application: the deploy would carry it to the host
exec env PYTHONPATH="$machineRoot/data/vpnmanager-app" PYTHONDONTWRITEBYTECODE=1 "${MVPN_APP_PYTHON:-python3}" "$machineRoot/sh-test/MvpnAppStartCheck.py"
