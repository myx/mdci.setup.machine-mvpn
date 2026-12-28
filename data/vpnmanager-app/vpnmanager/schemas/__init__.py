from typing import Union

from .auth import AuthRequest, AuthSuccess
from .swan import SwanList, SwanUpdate, SwanCreate, SwanDrop, SwanListAll, SwanBlockLogout, SwanUnBlock, SwanUnsetObserver, SwanSetObserver, SwanWgConfigResponse, SwanWgConfig, SwanAwgConfig, SwanAwgConfigResponse, SwanOvpnConfig

known_request_schemas = Union[AuthRequest, SwanList, SwanUpdate, SwanCreate, SwanDrop, SwanList, SwanDrop, SwanUnBlock, SwanBlockLogout, SwanListAll, SwanUnsetObserver, SwanSetObserver, SwanWgConfigResponse, SwanWgConfig, SwanAwgConfig, SwanOvpnConfig]

__all__ = ["known_request_schemas"]
