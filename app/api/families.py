from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.database import get_db
from app.core.security import (
    get_current_user,
    get_user_family,
    hash_master_pin,
    utc_now,
    verify_master_pin,
)
from app.models.schemas import (
    FamilyCreateRequest,
    FamilyMemberOut,
    FamilyOut,
    FamilyUpdateRequest,
    VerifyPinRequest,
)

router = APIRouter(prefix="/families", tags=["Families"])


def serialize_family(doc: Dict[str, Any]) -> FamilyOut:
    return FamilyOut(
        id=str(doc["_id"]),
        name=doc["name"],
        owner_id=doc["owner_id"],
        has_master_pin=bool(doc.get("master_pin_hash")),
        secret_hotkey=doc.get("secret_hotkey", "Ctrl+Alt+Shift+U"),
        security_version=doc.get("security_version", 1),
        members=[
            FamilyMemberOut(user_id=m["user_id"], role=m.get("role", "parent"))
            for m in doc.get("members", [])
        ],
        created_at=doc.get("created_at"),
    )


@router.get("/current", response_model=Optional[FamilyOut])
async def get_current_family(
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    user_id_str = str(user["_id"])
    family = await db["families"].find_one(
        {
            "$or": [
                {"owner_id": user_id_str},
                {"members.user_id": user_id_str},
            ]
        }
    )
    if not family:
        return None
    return serialize_family(family)


@router.post("", response_model=FamilyOut, status_code=status.HTTP_201_CREATED)
async def create_family(
    payload: FamilyCreateRequest,
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    user_id_str = str(user["_id"])
    existing = await db["families"].find_one(
        {
            "$or": [
                {"owner_id": user_id_str},
                {"members.user_id": user_id_str},
            ]
        }
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Tài khoản của bạn đã thuộc một Gia đình",
        )

    now = utc_now()
    doc = {
        "name": payload.name.strip(),
        "owner_id": user_id_str,
        "members": [{"user_id": user_id_str, "role": "owner"}],
        "master_pin_hash": hash_master_pin(payload.master_pin.strip()),
        "secret_hotkey": payload.secret_hotkey.strip(),
        "security_version": 1,
        "created_at": now,
        "updated_at": now,
    }
    res = await db["families"].insert_one(doc)
    doc["_id"] = res.inserted_id
    return serialize_family(doc)


@router.put("/current", response_model=FamilyOut)
async def update_current_family(
    payload: FamilyUpdateRequest,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    updates: Dict[str, Any] = {"updated_at": utc_now()}
    security_changed = False

    if payload.name is not None:
        updates["name"] = payload.name.strip()
    if payload.master_pin is not None and payload.master_pin.strip():
        updates["master_pin_hash"] = hash_master_pin(payload.master_pin.strip())
        security_changed = True
    if payload.secret_hotkey is not None and payload.secret_hotkey.strip():
        updates["secret_hotkey"] = payload.secret_hotkey.strip()
        security_changed = True

    update_query: Dict[str, Any] = {"$set": updates}
    if security_changed:
        update_query["$inc"] = {"security_version": 1}

    await db["families"].update_one({"_id": family["_id"]}, update_query)

    if security_changed:
        family_id_str = str(family["_id"])
        await db["devices"].update_many(
            {"family_id": family_id_str},
            {"$inc": {"policy_version": 1}},
        )

    updated = await db["families"].find_one({"_id": family["_id"]})
    return serialize_family(updated)


@router.post("/current/verify-pin")
async def verify_family_pin(
    payload: VerifyPinRequest,
    family: Dict[str, Any] = Depends(get_user_family),
):
    valid = verify_master_pin(payload.pin.strip(), family.get("master_pin_hash"))
    return {"valid": valid}
