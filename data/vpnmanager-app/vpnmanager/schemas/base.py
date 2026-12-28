from typing import Optional, Dict, Any

from pydantic import BaseModel, Field, root_validator


class Request(BaseModel):
    kind: str

    @classmethod
    def s(cls, **kwargs):
        my_kind = cls.schema()["properties"]["kind"].get("default")

        return cls(kind=my_kind, **kwargs)

    @root_validator(pre=True)
    def validate_kind(cls, values):
        my_kind = cls.schema()["properties"]["kind"].get("default")
        foreign_kind = values.get("kind")
        if my_kind != foreign_kind:
            raise ValueError(f"Schema mismatch, expected {my_kind}, got {foreign_kind}")
        return values

    class Config:
        extra = "forbid"
        allow_mutation = False
        # validate_all = True
        # validate_assignment = True


class Response(BaseModel):
    kind: str
    data: Optional[Dict]


class ExceptionResponse(Response):
    kind: str = Field("exception", const=True)
    code: str
    http_code: int
    details: Optional[Dict[str, Any]] = None
