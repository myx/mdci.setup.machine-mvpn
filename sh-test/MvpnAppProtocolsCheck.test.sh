#!/usr/bin/env bash
#
# The application names the four protocols the portal reads in the sign-in answer,
# from the four backend switches of the service environment.
# Needs MVPN_APP_PYTHON: a Python with data/vpnmanager-app/requirements.txt.

set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
"${MVPN_APP_PYTHON:-python3}" -c 'import pydantic, ast ; ast.unparse' 2> /dev/null || { echo 'FAIL no Python with the packages of the application: name one in MVPN_APP_PYTHON' ; exit 1 ; }
cd "$machineRoot/data/vpnmanager-app"
# no bytecode folder may appear in the application: the deploy would carry it to the host
exec env PYTHONPATH="$machineRoot/data/vpnmanager-app" PYTHONDONTWRITEBYTECODE=1 "${MVPN_APP_PYTHON:-python3}" "$machineRoot/sh-test/MvpnAppProtocolsCheck.py"
