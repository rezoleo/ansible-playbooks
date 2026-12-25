from typing import Annotated, Any, Literal

from ansible.errors import AnsibleFilterError
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    ValidationInfo,
    field_validator,
)


# Helper functions
def _to_plain(value: Any) -> Any:
    """Recursively convert Ansible containers/strings into plain Python types."""
    if isinstance(value, dict):
        return {str(k): _to_plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_plain(v) for v in value]
    if isinstance(value, str):
        return str(value)
    return value


def _format_errors(exc: ValidationError) -> str:
    """Error formatting helper function."""
    return "\n  - ".join(
        f"{'.'.join(str(p) for p in err['loc']) or '<root>'}: {err['msg']}"
        for err in exc.errors()
    )


def _unique(values: list[Any]) -> list[Any]:
    if len(values) != len(set(values)):
        raise ValueError("duplicate values are not allowed")
    return values


def _unique_names(items: list[Any]) -> list[Any]:
    names = [item.name for item in items]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        raise ValueError(f"duplicate names: {', '.join(duplicates)}")
    return items


# Configuration validation models

Name = Annotated[str, StringConstraints(min_length=1, strip_whitespace=True)]
Permission = Literal["read", "write", "owner"]


class Quotas(BaseModel):
    model_config = ConfigDict(extra="forbid")

    maxObjects: Annotated[int, Field(ge=0, strict=True)] | None = None
    maxSize: Annotated[int, Field(ge=0, strict=True)] | None = None


class Bucket(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Name
    quotas: Quotas = Field(default_factory=Quotas)


class KeyPerm(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Name of the bucket concerned
    name: Name
    access: Annotated[list[Permission], Field(min_length=1), AfterValidator(_unique)]

    @field_validator("name")
    @classmethod
    def _bucket_exists(cls, value: str, info: ValidationInfo) -> str:
        buckets = (info.context or {}).get("buckets")
        if buckets is not None and value not in buckets:
            raise ValueError(f"bucket '{value}' is not defined in garage_buckets")
        return value


class Key(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Name
    buckets: Annotated[list[KeyPerm], AfterValidator(_unique_names)] = Field(
        default_factory=list
    )


# Define adapters for validations

_BUCKETS_ADAPTER = TypeAdapter(Annotated[list[Bucket], AfterValidator(_unique_names)])
_KEYS_ADAPTER = TypeAdapter(Annotated[list[Key], AfterValidator(_unique_names)])


# Jinja filters

## Jinja validation filters


def validate_buckets(buckets: Any) -> list[dict[str, Any]]:
    plain = [] if buckets is None else _to_plain(buckets)
    try:
        validated = _BUCKETS_ADAPTER.validate_python(plain)
    except ValidationError as exc:
        raise AnsibleFilterError(
            "Invalid garage_buckets:\n  - " + _format_errors(exc)
        ) from None
    return [b.model_dump() for b in validated]


def validate_keys(keys: Any, buckets: Any) -> list[dict[str, Any]]:
    bucket_names = {b["name"] for b in validate_buckets(buckets)}
    plain = [] if keys is None else _to_plain(keys)
    try:
        validated = _KEYS_ADAPTER.validate_python(
            plain, context={"buckets": bucket_names}
        )
    except ValidationError as exc:
        raise AnsibleFilterError(
            "Invalid garage_keys:\n  - " + _format_errors(exc)
        ) from None
    return [k.model_dump() for k in validated]


# Jinja filter declaration


class FilterModule:
    def filters(self):
        return {
            "garage_validate_buckets": validate_buckets,
            "garage_validate_keys": validate_keys,
        }
