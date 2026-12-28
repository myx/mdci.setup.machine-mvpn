from typing import Union

from .auth import AuthRequest, AuthSuccess
from .swan import SwanList, SwanUpdate, SwanCreate, SwanDrop, SwanListAll, SwanBlockLogout, SwanUnBlock, SwanUnsetObserver, SwanSetObserver, SwanWgConfigResponse, SwanWgConfig, SwanAwgConfig, SwanAwgConfigResponse

known_request_schemas = Union[AuthRequest, SwanList, SwanUpdate, SwanCreate, SwanDrop, SwanList, SwanDrop, SwanUnBlock, SwanBlockLogout, SwanListAll, SwanUnsetObserver, SwanSetObserver, SwanWgConfigResponse, SwanWgConfig, SwanAwgConfig]

__all__ = ["known_request_schemas"]
