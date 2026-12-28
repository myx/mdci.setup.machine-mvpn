#!/usr/bin/env bash
#
# One lock across processes for a change of an account: a change waits while another
# process holds the lock at the lock file the setting names. The rows are in
# MvpnAppLockCheck.py, which runs against the stand-in host MvpnAppRig.py builds.
# It needs a Python that holds the packages of data/vpnmanager-app/requirements.txt:
# name it in MVPN_APP_PYTHON.

set -eu

machineRoot="$( cd "$( dirname "$0" )/.." && pwd )"
"${MVPN_APP_PYTHON:-python3}" -c 'import pydantic, jose, click' 2> /dev/null || { echo 'FAIL no Python with the packages of the application: name one in MVPN_APP_PYTHON' ; exit 1 ; }
cd "$machineRoot/data/vpnmanager-app"
# no bytecode folder may appear in the application: the deploy would carry it to the host
exec env PYTHONPATH="$machineRoot/data/vpnmanager-app" PYTHONDONTWRITEBYTECODE=1 "${MVPN_APP_PYTHON:-python3}" "$machineRoot/sh-test/MvpnAppLockCheck.py"
