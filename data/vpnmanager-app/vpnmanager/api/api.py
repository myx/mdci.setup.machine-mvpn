from asyncio import sleep, ensure_future
from logging import getLogger

import pydantic
from fastapi import FastAPI
from fastapi.encoders import jsonable_encoder
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import PlainTextResponse
from starlette.websockets import WebSocket, WebSocketDisconnect, WebSocketState

import vpnmanager.config
from vpnmanager.domain.accounts_storage import AccountsStorage
from vpnmanager.domain.authorization_provider import authorize, AuthRequired, AuthFailed
from vpnmanager.domain.os_config_service import OsConfigService
from vpnmanager.domain.swan_operations import handle_swan_operations
from vpnmanager.schemas import known_request_schemas, AuthRequest, AuthSuccess
from vpnmanager.schemas.base import ExceptionResponse
from vpnmanager.util.changelock import accountChangeLock

# Generating os related configs
os_config_service = OsConfigService()

app = FastAPI()


@app.on_event("startup")
def rebuildHostFiles():
    """Rebuild the RADIUS users file, the tunnel confs and the OS files at the start of the service."""
    AccountsStorage.fill_stores_from_accounts()
    # the hook writes the tunnel confs, under the lock the mesh command takes for the same files
    with accountChangeLock():
        os_config_service.generate_all_configs(at_start=True)


logger = getLogger(__name__)

app.add_middleware(
    CORSMiddleware,
    allow_origins=vpnmanager.config.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/robots.txt")
def robots():
    return PlainTextResponse("""
User-agent: *
Disallow: *
""")


async def schedule_update(current_user, websocket, request):
    logger = getLogger()
    try:
        while True:
            await sleep(5)
            if not (websocket.application_state == WebSocketState.CONNECTED and websocket.client_state == WebSocketState.CONNECTED):
                return False

            if current_user.state == 'observer':
                response = await handle_swan_operations(current_user, 'swan_list_all', request)
            else:
                response = await handle_swan_operations(current_user, 'swan_list', request)

            await websocket.send_json(response.dict())

    except Exception as e:
        logger.critical("Fatal exception", exc_info=e)


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    current_user = None
    update_task = None
    await websocket.accept()
    try:
        while True:
            data = await websocket.receive_json()
            try:
                request: known_request_schemas = pydantic.parse_obj_as(known_request_schemas, data)
                if isinstance(request, AuthRequest):
                    current_user = await authorize(request.token)
                    # one push loop a socket, for the user signed in last
                    if update_task:
                        update_task.cancel()

                    await websocket.send_json(AuthSuccess(username=current_user.username, tinc_hosts=os_config_service.get_tinc_hosts(), ipsec_enabled=vpnmanager.config.IPSEC_ENABLED, wg_enabled=vpnmanager.config.WG_ENABLED, awg_enabled=vpnmanager.config.AWG_ENABLED, ovpn_enabled=vpnmanager.config.OVPN_ENABLED).dict())

                    update_task = ensure_future(schedule_update(current_user, websocket, request))
                elif not current_user:
                    raise AuthRequired
                else:
                    response = await handle_swan_operations(current_user, request.kind, request)
                    await websocket.send_json(jsonable_encoder(response))
            except ValueError as e:  # noqa
                logger.critical('validation error', exc_info=e)
                await websocket.send_json(ExceptionResponse(code="bad_request", http_code=400).dict())
            except AuthRequired:
                await websocket.send_json(ExceptionResponse(code="auth_required", http_code=401).dict())
            except AuthFailed:
                await websocket.send_json(ExceptionResponse(code="auth_fault", http_code=403).dict())
            # except NotImplementedError:
            #     await websocket.send_json(ExceptionResponse(code="not_found", http_code=404).dict()) # noqa
            except Exception as e:
                logger.critical("Fatal exception", exc_info=e)
                await websocket.send_json(ExceptionResponse(code="internal_error", http_code=500).dict())
    except WebSocketDisconnect:
        pass
