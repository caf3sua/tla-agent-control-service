from typing import Any, Dict, List, Optional

from bson import ObjectId
from fastapi import APIRouter, Depends, Header, HTTPException, status

from app.core.database import get_db
from app.core.security import (
    get_current_user,
    get_user_family,
    hash_master_pin,
    resolve_optional_user_family,
    user_can_access_family,
    user_can_manage_family_members,
    utc_now,
    verify_master_pin,
)
from app.models.schemas import (
    FamilyAssignMembersRequest,
    FamilyCreateRequest,
    FamilyMemberOut,
    FamilyMemberRoleUpdateRequest,
    FamilyOut,
    FamilyUpdateRequest,
    VerifyPinRequest,
)

router = APIRouter(prefix="/families", tags=["Families"])


async def serialize_families_enriched(docs: List[Dict[str, Any]], db) -> List[FamilyOut]:
    if not docs:
        return []

    family_ids = [str(d["_id"]) for d in docs]

    # Collect all referenced user_ids across owners and members
    user_obj_ids: set[ObjectId] = set()
    for d in docs:
        if d.get("owner_id") and ObjectId.is_valid(d["owner_id"]):
            user_obj_ids.add(ObjectId(d["owner_id"]))
        for m in d.get("members", []):
            uid = m.get("user_id")
            if uid and ObjectId.is_valid(uid):
                user_obj_ids.add(ObjectId(uid))

    users_map: Dict[str, Dict[str, Any]] = {}
    if user_obj_ids:
        user_docs = await db["users"].find(
            {"_id": {"$in": list(user_obj_ids)}},
            {"password_hash": 0},
        ).to_list(length=500)
        for u in user_docs:
            users_map[str(u["_id"])] = u

    # Count devices per family in one aggregation
    dev_counts: Dict[str, int] = {}
    agg = await db["devices"].aggregate(
        [
            {"$match": {"family_id": {"$in": family_ids}}},
            {"$group": {"_id": "$family_id", "count": {"$sum": 1}}},
        ]
    ).to_list(length=500)
    for row in agg:
        dev_counts[row["_id"]] = int(row["count"])

    result: List[FamilyOut] = []
    for doc in docs:
        fid = str(doc["_id"])
        raw_members = list(doc.get("members", []))

        # Ensure owner_id is always represented in members list
        owner_id = doc.get("owner_id", "")
        seen_uids: set[str] = set()
        members_out: List[FamilyMemberOut] = []

        for m in raw_members:
            uid = m.get("user_id", "")
            if not uid or uid in seen_uids:
                continue
            seen_uids.add(uid)
            u_info = users_map.get(uid)
            members_out.append(
                FamilyMemberOut(
                    user_id=uid,
                    role=m.get("role", "owner" if uid == owner_id else "parent"),
                    username=u_info.get("username") if u_info else None,
                    email=u_info.get("email") if u_info else None,
                    full_name=(u_info.get("full_name") or u_info.get("username") or u_info.get("email"))
                    if u_info
                    else "Tài khoản đã xóa",
                    avatar_url=u_info.get("avatar_url") if u_info else None,
                    system_role=u_info.get("role") if u_info else None,
                )
            )

        if owner_id and owner_id not in seen_uids and owner_id in users_map:
            u_info = users_map[owner_id]
            members_out.insert(
                0,
                FamilyMemberOut(
                    user_id=owner_id,
                    role="owner",
                    username=u_info.get("username"),
                    email=u_info.get("email"),
                    full_name=u_info.get("full_name") or u_info.get("username") or u_info.get("email"),
                    avatar_url=u_info.get("avatar_url"),
                    system_role=u_info.get("role"),
                ),
            )

        result.append(
            FamilyOut(
                id=fid,
                name=doc["name"],
                owner_id=owner_id,
                has_master_pin=bool(doc.get("master_pin_hash")),
                secret_hotkey=doc.get("secret_hotkey", "Ctrl+Alt+Shift+U"),
                security_version=int(doc.get("security_version", 1)),
                device_count=dev_counts.get(fid, 0),
                members=members_out,
                created_at=doc.get("created_at"),
            )
        )

    return result


async def serialize_family_one(doc: Dict[str, Any], db) -> FamilyOut:
    items = await serialize_families_enriched([doc], db)
    return items[0]


async def _get_family_by_id_or_404(family_id: str, db) -> Dict[str, Any]:
    if not ObjectId.is_valid(family_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="ID Gia đình không hợp lệ")
    doc = await db["families"].find_one({"_id": ObjectId(family_id)})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy Gia đình")
    return doc


@router.get("", response_model=List[FamilyOut])
async def list_accessible_families(
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    """Lists all families the user can manage (all families if Admin, assigned families if Parent)."""
    if user.get("role") == "admin":
        docs = await db["families"].find({}).sort("created_at", 1).to_list(length=300)
    else:
        uid = str(user["_id"])
        docs = (
            await db["families"]
            .find({"$or": [{"owner_id": uid}, {"members.user_id": uid}]})
            .sort("created_at", 1)
            .to_list(length=100)
        )
    return await serialize_families_enriched(docs, db)


@router.get("/current", response_model=Optional[FamilyOut])
async def get_current_family(
    user: Dict[str, Any] = Depends(get_current_user),
    x_family_id: Optional[str] = Header(default=None, alias="X-Family-Id"),
    db=Depends(get_db),
):
    family = await resolve_optional_user_family(user, db, x_family_id)
    if not family:
        return None
    return await serialize_family_one(family, db)


@router.post("", response_model=FamilyOut, status_code=status.HTTP_201_CREATED)
async def create_family(
    payload: FamilyCreateRequest,
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    creator_id = str(user["_id"])
    members_dict: Dict[str, str] = {creator_id: "owner"}

    # Admin can assign multiple user accounts immediately upon creating a family
    if user.get("role") == "admin" and payload.member_user_ids:
        for raw_uid in payload.member_user_ids:
            uid = raw_uid.strip()
            if ObjectId.is_valid(uid):
                exists = await db["users"].find_one({"_id": ObjectId(uid)}, {"_id": 1})
                if exists and uid not in members_dict:
                    members_dict[uid] = "parent"

    members_list = [{"user_id": uid, "role": role} for uid, role in members_dict.items()]

    now = utc_now()
    doc = {
        "name": payload.name.strip(),
        "owner_id": creator_id,
        "members": members_list,
        "master_pin_hash": hash_master_pin(payload.master_pin.strip()),
        "secret_hotkey": payload.secret_hotkey.strip(),
        "security_version": 1,
        "created_at": now,
        "updated_at": now,
    }
    res = await db["families"].insert_one(doc)
    doc["_id"] = res.inserted_id
    return await serialize_family_one(doc, db)


async def _apply_family_update(
    family: Dict[str, Any],
    payload: FamilyUpdateRequest,
    db,
) -> FamilyOut:
    updates: Dict[str, Any] = {"updated_at": utc_now()}
    security_changed = False

    if payload.name is not None and payload.name.strip():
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
    return await serialize_family_one(updated, db)


@router.put("/current", response_model=FamilyOut)
async def update_current_family(
    payload: FamilyUpdateRequest,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    return await _apply_family_update(family, payload, db)


@router.put("/{family_id}", response_model=FamilyOut)
async def update_family_by_id(
    family_id: str,
    payload: FamilyUpdateRequest,
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    family = await _get_family_by_id_or_404(family_id, db)
    if not user_can_access_family(user, family):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Không có quyền sửa Gia đình này")
    return await _apply_family_update(family, payload, db)


@router.delete("/{family_id}")
async def delete_family(
    family_id: str,
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    family = await _get_family_by_id_or_404(family_id, db)
    if not user_can_manage_family_members(user, family):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ Admin hoặc Chủ gia đình mới được phép xóa Gia đình",
        )

    fid = str(family["_id"])
    await db["devices"].delete_many({"family_id": fid})
    await db["pairing_codes"].delete_many({"family_id": fid})
    await db["daily_usage"].delete_many({"family_id": fid})
    await db["web_histories"].delete_many({"family_id": fid})
    await db["software_events"].delete_many({"family_id": fid})
    await db["families"].delete_one({"_id": family["_id"]})
    return {"ok": True}


# ---------------- Multi-Account Family Member Management ----------------

@router.post("/{family_id}/members", response_model=FamilyOut)
async def assign_family_members(
    family_id: str,
    payload: FamilyAssignMembersRequest,
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    family = await _get_family_by_id_or_404(family_id, db)
    if not user_can_manage_family_members(user, family):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ Admin hoặc Chủ gia đình mới có quyền gán thêm tài khoản quản lý",
        )

    target_users: List[Dict[str, Any]] = []

    # 1. Resolve from explicit user_ids list (Admin multi-select)
    if payload.user_ids:
        valid_oids = [ObjectId(uid.strip()) for uid in payload.user_ids if ObjectId.is_valid(uid.strip())]
        if valid_oids:
            found = await db["users"].find({"_id": {"$in": valid_oids}}).to_list(length=200)
            target_users.extend(found)

    # 2. Resolve from username / email identifier
    if payload.identifier and payload.identifier.strip():
        ident = payload.identifier.strip().lower()
        found_one = await db["users"].find_one({"$or": [{"username": ident}, {"email": ident}]})
        if not found_one:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Không tìm thấy tài khoản nào với username/email: {payload.identifier}",
            )
        target_users.append(found_one)

    if not target_users:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Vui lòng chọn ít nhất 1 tài khoản hợp lệ để gán vào Gia đình",
        )

    existing_members: List[Dict[str, str]] = list(family.get("members", []))
    owner_id = family.get("owner_id", "")
    if owner_id and not any(m.get("user_id") == owner_id for m in existing_members):
        existing_members.insert(0, {"user_id": owner_id, "role": "owner"})

    existing_by_uid = {m["user_id"]: m for m in existing_members if m.get("user_id")}

    for u in target_users:
        uid = str(u["_id"])
        if uid in existing_by_uid:
            existing_by_uid[uid]["role"] = payload.role
        else:
            existing_by_uid[uid] = {"user_id": uid, "role": payload.role}

    new_members = list(existing_by_uid.values())
    new_owner_id = owner_id
    if payload.role == "owner" and target_users:
        new_owner_id = str(target_users[0]["_id"])
    elif not new_owner_id and new_members:
        new_owner_id = new_members[0]["user_id"]

    await db["families"].update_one(
        {"_id": family["_id"]},
        {
            "$set": {
                "members": new_members,
                "owner_id": new_owner_id,
                "updated_at": utc_now(),
            }
        },
    )

    updated = await db["families"].find_one({"_id": family["_id"]})
    return await serialize_family_one(updated, db)


@router.patch("/{family_id}/members/{target_user_id}", response_model=FamilyOut)
async def update_family_member_role(
    family_id: str,
    target_user_id: str,
    payload: FamilyMemberRoleUpdateRequest,
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    family = await _get_family_by_id_or_404(family_id, db)
    if not user_can_manage_family_members(user, family):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ Admin hoặc Chủ gia đình mới được thay đổi vai trò thành viên",
        )

    members = list(family.get("members", []))
    found = False
    for m in members:
        if m.get("user_id") == target_user_id:
            m["role"] = payload.role
            found = True
            break

    if not found:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tài khoản này chưa thuộc Gia đình")

    owner_id = family.get("owner_id", "")
    if payload.role == "owner":
        owner_id = target_user_id
    elif owner_id == target_user_id:
        next_owner = next((m["user_id"] for m in members if m.get("role") == "owner"), None)
        if next_owner:
            owner_id = next_owner

    await db["families"].update_one(
        {"_id": family["_id"]},
        {"$set": {"members": members, "owner_id": owner_id, "updated_at": utc_now()}},
    )
    updated = await db["families"].find_one({"_id": family["_id"]})
    return await serialize_family_one(updated, db)


@router.delete("/{family_id}/members/{target_user_id}", response_model=FamilyOut)
async def remove_family_member(
    family_id: str,
    target_user_id: str,
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    family = await _get_family_by_id_or_404(family_id, db)
    if not user_can_manage_family_members(user, family):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ Admin hoặc Chủ gia đình mới được gỡ tài khoản khỏi Gia đình",
        )

    members = [m for m in family.get("members", []) if m.get("user_id") != target_user_id]
    if not members and user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Gia đình cần có ít nhất 1 tài khoản quản lý",
        )

    owner_id = family.get("owner_id", "")
    if owner_id == target_user_id:
        next_owner = next((m["user_id"] for m in members if m.get("role") == "owner"), None)
        if not next_owner and members:
            members[0]["role"] = "owner"
            next_owner = members[0]["user_id"]
        owner_id = next_owner or ""

    await db["families"].update_one(
        {"_id": family["_id"]},
        {"$set": {"members": members, "owner_id": owner_id, "updated_at": utc_now()}},
    )
    updated = await db["families"].find_one({"_id": family["_id"]})
    return await serialize_family_one(updated, db)


@router.post("/current/verify-pin")
async def verify_family_pin(
    payload: VerifyPinRequest,
    family: Dict[str, Any] = Depends(get_user_family),
):
    valid = verify_master_pin(payload.pin.strip(), family.get("master_pin_hash"))
    return {"valid": valid}
