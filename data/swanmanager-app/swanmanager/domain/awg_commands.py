"""Simple wrapper around AmneziaWG commands"""
import logging
import shlex
import subprocess

logger = logging.getLogger(__name__)


def execute(command, input=None, suppressoutput=False, suppresserrors=False):
    args = shlex.split(command)
    stdin = None if input is None else subprocess.PIPE
    input = None if input is None else input.encode('utf-8')
    nsp = subprocess.Popen(args, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = nsp.communicate(input=input)
    if err is not None:
        err = err.decode('utf8')
        if not suppresserrors and (len(err) > 0):
            logger.error(err)
    out = out.decode('utf8')
    if not suppressoutput and (len(out) > 0):
        print(out)
    nsp.wait()
    return out, err, nsp.returncode


def generate_privatekey():
    out, err, returncode = execute('awg genkey', suppressoutput=True)
    if (returncode != 0) or (len(err) > 0):
        return None
    return out.strip()


def get_publickey(awg_private):
    if awg_private is None:
        return None
    out, err, returncode = execute('awg pubkey', input=awg_private, suppressoutput=True)
    if (returncode != 0) or (len(err) > 0):
        return None
    return out.strip()


def generate_keypair():
    awg_private = generate_privatekey()
    awg_public = get_publickey(awg_private)
    return awg_private, awg_public
