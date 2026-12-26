from datetime import timedelta
from typing import Any, Dict, List

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, status
from pymongo.errors import DuplicateKeyError

from app.api.auth import build_user_out
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import get_current_admin, hash_password, utc_now
from app.models.schemas import (
    AdminUserCreateRequest,
    AdminUserUpdateRequest,
    UserOut,
)

router = APIRouter(prefix="/admin", tags=["Admin"])


@router.get("/overview")
async def admin_overview(
    _admin: Dict[str, Any] = Depends(get_current_admin),
    db=Depends(get_db),
):
    settings = get_settings()
    now = utc_now()
    online_cutoff = now - timedelta(seconds=settings.DEVICE_ONLINE_THRESHOLD_SECONDS)

    total_users = await db["users"].count_documents({})
    total_families = await db["families"].count_documents({})
    total_devices = await db["devices"].count_documents({})
    online_devices = await db["devices"].count_documents({"last_seen_at": {"$gte": online_cutoff}})

    return {
        "total_users": total_users,
        "total_families": total_families,
        "total_devices": total_devices,
        "online_devices": online_devices,
    }


@router.get("/users", response_model=List[UserOut])
async def admin_list_users(
    _admin: Dict[str, Any] = Depends(get_current_admin),
    db=Depends(get_db),
):
    users = await db["users"].find({}).sort("created_at", -1).to_list(length=200)
    out: List[UserOut] = []
    for u in users:
        out.append(await build_user_out(u, db))
    return out


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def admin_create_user(
    payload: AdminUserCreateRequest,
    _admin: Dict[str, Any] = Depends(get_current_admin),
    db=Depends(get_db),
):
    doc: Dict[str, Any] = {
        "username": payload.username.strip().lower(),
        "password_hash": hash_password(payload.password),
        "full_name": payload.full_name.strip(),
        "role": payload.role,
        "auth_providers": ["local"],
        "is_active": True,
        "created_at": utc_now(),
        "last_login_at": None,
    }
    if payload.email and payload.email.strip():
        doc["email"] = payload.email.strip().lower()

    try:
        res = await db["users"].insert_one(doc)
        doc["_id"] = res.inserted_id
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Username hoặc Email đã tồn tại")

    return await build_user_out(doc, db)


@router.patch("/users/{user_id}", response_model=UserOut)
async def admin_update_user(
    user_id: str,
    payload: AdminUserUpdateRequest,
    admin: Dict[str, Any] = Depends(get_current_admin),
    db=Depends(get_db),
):
    if not ObjectId.is_valid(user_id):
        raise HTTPException(status_code=404, detail="ID không hợp lệ")

    target = await db["users"].find_one({"_id": ObjectId(user_id)})
    if not target:
        raise HTTPException(status_code=404, detail="Không tìm thấy người dùng")

    if str(target["_id"]) == str(admin["_id"]) and payload.is_active is False:
        raise HTTPException(status_code=400, detail="Không thể tự khóa tài khoản Admin đang đăng nhập")

    updates: Dict[str, Any] = {}
    if payload.full_name is not None:
        updates["full_name"] = payload.full_name.strip()
    if payload.role is not None:
        updates["role"] = payload.role
    if payload.is_active is not None:
        updates["is_active"] = payload.is_active
    if payload.new_password is not None:
        updates["password_hash"] = hash_password(payload.new_password)
        updates["password_customized"] = True
        updates["auth_providers"] = list(set(target.get("auth_providers", []) + ["local"]))

    if updates:
        await db["users"].update_one({"_id": target["_id"]}, {"$set": updates})

    updated = await db["users"].find_one({"_id": target["_id"]})
    return await build_user_out(updated, db)


@router.get("/families")
async def admin_list_families(
    _admin: Dict[str, Any] = Depends(get_current_admin),
    db=Depends(get_db),
):
    families = await db["families"].find({}).sort("created_at", -1).to_list(length=200)
    result = []
    for f in families:
        fid = str(f["_id"])
        dev_count = await db["devices"].count_documents({"family_id": fid})
        result.append(
            {
                "id": fid,
                "name": f.get("name"),
                "owner_id": f.get("owner_id"),
                "secret_hotkey": f.get("secret_hotkey"),
                "device_count": dev_count,
                "created_at": f.get("created_at"),
            }
        )
    return result
