"""API-host AI routes.

AI has read/write capabilities only. Physical deletion, history deletion,
restore and adjudication are not AI capabilities and are denied explicitly, not
just left unregistered.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from ..auth.principal import Capability, Principal, get_principal, require_capability
from .errors import forbidden, not_implemented, unauthenticated

router = APIRouter(prefix="/ai/v1", tags=["ai"])


@router.get("/items", dependencies=[Depends(require_capability(Capability.AI_READ))])
def list_items() -> None:
    raise not_implemented()


@router.post("/items", dependencies=[Depends(require_capability(Capability.AI_WRITE))])
def create_item() -> None:
    raise not_implemented()


@router.patch("/items/{item_id}/fields", dependencies=[Depends(require_capability(Capability.AI_WRITE))])
def patch_fields(item_id: str) -> None:
    raise not_implemented()


@router.get("/quota", dependencies=[Depends(require_capability(Capability.AI_READ))])
def quota() -> None:
    raise not_implemented()


@router.delete("/items/{item_id}")
def delete_item(item_id: str, principal: Principal | None = Depends(get_principal)) -> None:
    if principal is None:
        raise unauthenticated()
    # No AI key ever carries deletion capability; this is a fixed boundary.
    raise forbidden("ai_delete_forbidden")


__all__ = ["router"]
