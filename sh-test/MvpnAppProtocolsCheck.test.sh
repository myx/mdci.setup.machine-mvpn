#!/usr/bin/env bash
#
# The application names the protocols of its server in the sign-in answer, from
# SWANMANAGER_PROTOCOLS, and a server with none set answers as it always did.
# The rows are in MvpnAppProtocolsCheck.py, which needs a Python that holds the
# packages of data/swanmanager-app/requirements.txt: name it in MVPN_APP_PYTHON.

set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
"${MVPN_APP_PYTHON:-python3}" -c 'import pydantic, ast ; ast.unparse' 2> /dev/null || { echo 'FAIL no Python with the packages of the application: name one in MVPN_APP_PYTHON' ; exit 1 ; }
cd "$machineRoot/data/swanmanager-app"
# no bytecode folder may appear in the application: the deploy would carry it to the host
exec env PYTHONPATH="$machineRoot/data/swanmanager-app" PYTHONDONTWRITEBYTECODE=1 "${MVPN_APP_PYTHON:-python3}" "$machineRoot/sh-test/MvpnAppProtocolsCheck.py"
