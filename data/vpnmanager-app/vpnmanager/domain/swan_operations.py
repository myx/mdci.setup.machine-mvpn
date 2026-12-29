import datetime
from logging import getLogger
from typing import List, Union

import vpnmanager.config
from vpnmanager.domain import openvpn_service
from vpnmanager.domain.accounts_storage import AccountsStorage
from vpnmanager.domain.authorization_errors import AuthFailed
from vpnmanager.domain.swan_command import SwanCommandSession
from vpnmanager.schemas import SwanList, SwanDrop, SwanUpdate, SwanCreate
from vpnmanager.schemas.auth import AuthPayload
from vpnmanager.schemas.swan import SwanStateResponse, SwanListAll, SwanBlockLogout, SwanUnBlock, SwanUnsetObserver, SwanSetObserver, SwanWgConfigResponse, \
    SwanWgConfig, SwanAwgConfig, SwanAwgConfigResponse, SwanOvpnConfig, SwanOvpnConfigResponse

storage = AccountsStorage()

logger = getLogger()

local_state = {'session': None}


# for sas in sesssion.list_sas():
#     for conn_name, con_item in sas.items():
#         print(con_item['remote-id'])


def get_sas():
    if local_state['session'] is None:
        if vpnmanager.config.SWAN_COMMAND:
            local_state['session'] = SwanCommandSession()
        else:
            import vici
            local_state['session'] = vici.Session()
    return local_state['session'].list_sas()


def extend_with_stats(slugs):
    mapping = {s['swan_id']: s for s in slugs}

    try:
        try:
            if vpnmanager.config.IPSEC_ENABLED:
                for sa in get_sas():
                    for connection, sas in sa.items():
                        if 'remote-eap-id' in sas:
                            remote_id = sas['remote-eap-id'].decode()
                        else:
                            remote_id = sas['remote-id'].decode()

                        if remote_id in mapping.keys():
                            target = mapping[remote_id]
                            target['status'] = sas['state'].decode()
                            target['is_online'] = target['status'] == 'ESTABLISHED'

                            if target['is_online']:
                                target['last_login_at'] = (datetime.datetime.now() - datetime.timedelta(
                                    seconds=int(sas['established']))).timestamp()
                                target['remote_host'] = sas['remote-host'].decode() if sas['remote-host'] else None

                                for csas, stat in sas['child-sas'].items():
                                    target['bytes_in'] = int(stat['bytes-in'])
                                    target['bytes_out'] = int(stat['bytes-out'])
                                    target['packets_in'] = int(stat['packets-in'])
                                    target['packets_out'] = int(stat['packets-out'])
        except Exception:
            pass

        if vpnmanager.config.WG_ENABLED:
            try:
                mapping = {s['wg_public']: s for s in slugs if s.get('wg_public')}
                transfers = storage.get_wg_transfer()
                handshakes = storage.get_wg_latest_handshake()
                statuses = storage.get_wg_status()
                for public in mapping.keys():
                    target = mapping.get(public)
                    if not target:
                        continue
                    target['wg_is_online'] = True if statuses.get(public) == 'online' else False
                    if target['wg_is_online']:
                        target['wg_last_login_at'] = handshakes[public]
                        target['wg_bytes_in'] = abs(transfers[public]['rx'] - target.get('wg_total_receive', 0))
                        target['wg_bytes_out'] = abs(transfers[public]['tx'] - target.get('wg_total_sent', 0))
            except Exception as e:
                logger.critical('Error extending with wg state', exc_info=e)

        # AmneziaWG
        if vpnmanager.config.AWG_ENABLED:
            mapping = {s['awg_public']: s for s in slugs if s.get('awg_public')}
            handshakes = storage.get_awg_latest_handshake()
            transfers  = storage.get_awg_transfer()
            now = datetime.datetime.now()
            threshold = datetime.timedelta(minutes=vpnmanager.config.AWG_HANDSHAKE_TIME)
            for public, target in mapping.items():
                ts = handshakes.get(public, 0)
                target['awg_is_online'] = bool(ts) and (now - datetime.datetime.fromtimestamp(ts) < threshold)
                if target['awg_is_online']:
                    target['awg_last_login_at'] = ts
                    t = transfers.get(public, {})
                    target['awg_bytes_in']  = abs(t.get('rx', 0) - target.get('awg_total_receive', 0))
                    target['awg_bytes_out'] = abs(t.get('tx', 0) - target.get('awg_total_sent', 0))

        return slugs
    except Exception as e:
        logger.critical('Error extending', exc_info=e)
        return slugs


def _handle_logout(swan_id):
    if vpnmanager.config.OVPN_ENABLED:
        openvpn_service.disconnect(swan_id)
    if not vpnmanager.config.IPSEC_ENABLED:
        return
    try:
        for sa in get_sas():
            for connection, sas in sa.items():
                if 'remote-eap-id' in sas:
                    remote_id = sas['remote-eap-id'].decode()
                else:
                    remote_id = sas['remote-id'].decode()
                if remote_id != swan_id:
                    continue

                try:
                    local_state['session'].request('terminate', {'ike-id': sas['uniqueid'], 'force': True})
                except:
                    pass
    except Exception:
        pass


async def handle_swan_operations(
        current_user: AuthPayload, operation: str,
        details: Union[SwanList, SwanDrop, SwanCreate, SwanUpdate, SwanUnBlock, SwanBlockLogout, SwanListAll, SwanUnsetObserver, SwanSetObserver, SwanWgConfig, SwanAwgConfig, SwanOvpnConfig]
) -> Union[SwanStateResponse, SwanWgConfigResponse, SwanAwgConfigResponse, SwanOvpnConfigResponse]:

    if operation == 'swan_wg_config':
        config = _handle_wg_config(current_user.username, details.id)
        return SwanWgConfigResponse(username=current_user.username, config=config)
    elif operation == 'swan_awg_config':
        config = _handle_awg_config(current_user.username, details.id)
        return SwanAwgConfigResponse(username=current_user.username, config=config)
    elif operation == 'swan_ovpn_config':
        config = storage.ovpn_config(current_user.username, details.id)
        return SwanOvpnConfigResponse(username=current_user.username, config=config)
    elif operation == "swan_block_logout":
        # the right to the login is read first: after it, a hook that fails still ends the session
        storage.read_accounts_and_check_access(current_user.username, details.id, current_user.is_admin)
        try:
            _handle_block(current_user.username, details.id, current_user.is_admin)
        finally:
            _handle_logout(details.id)
    elif operation == "swan_delete":
        storage.read_accounts_and_check_access(current_user.username, details.id, current_user.is_admin)
        try:
            _handle_delete(current_user.username, details.id, current_user.is_admin)
        finally:
            _handle_logout(details.id)
    elif operation == "swan_unblock":
        _handle_unblock(current_user.username, details.id, current_user.is_admin)
    elif operation in ('swan_set_observer', 'swan_unset_observer'):
        if current_user.is_admin is not True:
            raise AuthFailed()
        current_user.state = 'observer' if operation == 'swan_set_observer' else None

    if current_user.role == 'manager' and operation in ("swan_create", "swan_update"):
        login_limits = {'allow-lan': details.allow_lan, 'allow-internet': details.allow_internet, 'allow-nodes': details.allow_nodes}
        _handle_write(user_id=details.user_id, created_by=current_user.username, slug=details.slug, secret=details.secret, exit_node=details.exit_node, login_limits=login_limits)

    if operation == 'swan_list_all' or current_user.state == 'observer':
        if current_user.is_admin is True:
            slugs = _handle_list_all()
        else:
            raise AuthFailed()
    else:
        slugs = _handle_list(current_user.username)

    slugs = extend_with_stats(slugs=slugs)

    return SwanStateResponse(username=current_user.username, slugs=slugs)


def _handle_list(username) -> List[str]:
    return storage.list_logins(username)


def _handle_list_all():
    return storage.list_logins()


def _handle_write(user_id: str, created_by: str, slug: str, secret: str, exit_node: str, login_limits: dict):
    storage.write(user_id, created_by, slug, secret, exit_node, login_limits)


def _handle_delete(username, swan_id, is_admin=False):
    storage.delete(username, swan_id, is_admin)


def _handle_wg_config(username: str, swan_id: str):
    return storage.wg_config(username, swan_id)


def _handle_awg_config(username: str, swan_id: str):
    return storage.awg_config(username, swan_id)


def _handle_block(username, swan_id, is_admin=False):
    storage.block(username, swan_id, is_admin)


def _handle_unblock(username, swan_id, is_admin=False):
    storage.unblock(username, swan_id, is_admin)
