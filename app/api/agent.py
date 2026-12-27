import uuid
from typing import Any, Dict

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, status
from pymongo import ReturnDocument
from pymongo.errors import BulkWriteError

from app.core.database import get_db
from app.core.security import generate_device_token, get_current_device, utc_now
from app.models.schemas import (
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AgentLocalOverrideRequest,
    AgentLogBatchRequest,
    AgentPairRequest,
    AgentPairResponse,
    DeviceControlsModel,
    FamilySecuritySync,
    TimePolicyModel,
)

router = APIRouter(prefix="/agent", tags=["Agent"])


@router.post("/pair", response_model=AgentPairResponse)
async def pair_agent(payload: AgentPairRequest, db=Depends(get_db)):
    code = payload.pairing_code.strip().upper()
    now = utc_now()

    code_doc = await db["pairing_codes"].find_one(
        {
            "code": code,
            "used": False,
            "expires_at": {"$gt": now},
        }
    )
    if not code_doc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã ghép nối không tồn tại, đã sử dụng hoặc đã hết hạn (15 phút)",
        )

    family_id_str = code_doc["family_id"]
    if not ObjectId.is_valid(family_id_str):
        raise HTTPException(status_code=400, detail="Gia đình không hợp lệ")

    family = await db["families"].find_one({"_id": ObjectId(family_id_str)})
    if not family:
        raise HTTPException(status_code=404, detail="Không tìm thấy Gia đình tương ứng")

    raw_token, token_hash = generate_device_token()
    default_controls = DeviceControlsModel().model_dump()
    default_time_policy = TimePolicyModel().model_dump()

    device_doc = {
        "family_id": family_id_str,
        "name": code_doc.get("expected_device_name") or payload.hostname.strip(),
        "hostname": payload.hostname.strip(),
        "os_version": payload.os_version.strip(),
        "agent_version": payload.agent_version.strip(),
        "token_hash": token_hash,
        "last_seen_at": now,
        "policy_version": 1,
        "controls": default_controls,
        "time_policy": default_time_policy,
        "reported_state": {
            "is_screen_locked": False,
            "lock_reason": None,
            "is_network_blocked": False,
            "active_seconds_today": 0,
            "active_seconds_mtd": 0,
            "applied_policy_version": 1,
            "current_user": None,
        },
        "created_at": now,
        "updated_at": now,
    }
    res = await db["devices"].insert_one(device_doc)
    device_id_str = str(res.inserted_id)

    await db["pairing_codes"].update_one(
        {"_id": code_doc["_id"]},
        {"$set": {"used": True, "device_id": device_id_str}},
    )

    return AgentPairResponse(
        device_id=device_id_str,
        device_token=raw_token,
        device_name=device_doc["name"],
        family_id=family_id_str,
        family_name=family["name"],
        policy_version=1,
        controls=DeviceControlsModel(**default_controls),
        time_policy=TimePolicyModel(**default_time_policy),
        family_security=FamilySecuritySync(
            master_pin_hash=family.get("master_pin_hash", ""),
            secret_hotkey=family.get("secret_hotkey", "Ctrl+Alt+Shift+U"),
            security_version=int(family.get("security_version", 1)),
        ),
    )


@router.post("/heartbeat", response_model=AgentHeartbeatResponse)
async def agent_heartbeat(
    payload: AgentHeartbeatRequest,
    device: Dict[str, Any] = Depends(get_current_device),
    db=Depends(get_db),
):
    now = utc_now()
    device_id_str = str(device["_id"])
    family_id_str = device["family_id"]
    month_str = payload.date[:7]

    raw_controls = device.get("controls") or {}
    monitoring_enabled = bool(raw_controls.get("monitoring_enabled", True))

    # 1. Upsert today's usage ONLY when monitoring is active
    if monitoring_enabled:
        usage_doc = await db["daily_usage"].find_one_and_update(
            {"device_id": device_id_str, "date": payload.date},
            {
                "$set": {
                    "family_id": family_id_str,
                    "month": month_str,
                    "updated_at": now,
                },
                "$max": {
                    "active_seconds": payload.active_seconds_today,
                    "idle_seconds": payload.idle_seconds_today,
                },
            },
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
        today_active_seconds = int(usage_doc.get("active_seconds", payload.active_seconds_today))
    else:
        existing_usage = await db["daily_usage"].find_one({"device_id": device_id_str, "date": payload.date})
        today_active_seconds = int(existing_usage.get("active_seconds", 0)) if existing_usage else 0

    # 2. Aggregate MTD active seconds for this device & month
    agg = await db["daily_usage"].aggregate(
        [
            {"$match": {"device_id": device_id_str, "month": month_str}},
            {"$group": {"_id": None, "total": {"$sum": "$active_seconds"}}},
        ]
    ).to_list(length=1)
    mtd_active_seconds = int(agg[0]["total"]) if agg else today_active_seconds

    # 3. Update device last_seen_at & reported_state
    effective_ver = payload.agent_version or device.get("agent_version", "1.0.0")
    set_fields: Dict[str, Any] = {
        "last_seen_at": now,
        "reported_state": {
            "is_monitoring_active": monitoring_enabled and payload.is_monitoring_active,
            "is_screen_locked": False if not monitoring_enabled else payload.is_screen_locked,
            "lock_reason": None if not monitoring_enabled else payload.lock_reason,
            "is_network_blocked": False if not monitoring_enabled else payload.is_network_blocked,
            "active_seconds_today": today_active_seconds,
            "active_seconds_mtd": mtd_active_seconds,
            "applied_policy_version": payload.policy_version,
            "current_user": payload.current_user,
        },
    }
    if payload.agent_version:
        set_fields["agent_version"] = payload.agent_version

    await db["devices"].update_one({"_id": device["_id"]}, {"$set": set_fields})

    # 4. Delta policy check
    server_policy_version = int(device.get("policy_version", 1))
    changed = payload.force_sync or (payload.policy_version != server_policy_version)

    if not changed:
        return AgentHeartbeatResponse(
            changed=False,
            policy_version=server_policy_version,
            today_active_seconds=today_active_seconds,
            mtd_active_seconds=mtd_active_seconds,
            server_time=now,
        )

    family = await db["families"].find_one({"_id": ObjectId(family_id_str)})
    family_security = FamilySecuritySync(
        master_pin_hash=family.get("master_pin_hash", "") if family else "",
        secret_hotkey=family.get("secret_hotkey", "Ctrl+Alt+Shift+U") if family else "Ctrl+Alt+Shift+U",
        security_version=int(family.get("security_version", 1)) if family else 1,
    )

    out_controls = DeviceControlsModel(**raw_controls)
    out_time_policy = TimePolicyModel(**(device.get("time_policy") or {}))

    # Backward-compatibility shim for legacy v1.0.0 agents before they are upgraded to v1.1.0+
    if effective_ver == "1.0.0":
        if not out_controls.monitoring_enabled:
            out_controls.force_lock_screen = False
            out_controls.network_blocked = False
            out_controls.software_install_policy = "allow"
            out_time_policy.daily_limit_minutes = 1440
            out_time_policy.weekday_limits = None
            out_time_policy.allowed_windows = []
        elif not out_controls.time_limit_enabled:
            out_time_policy.daily_limit_minutes = 1440
            out_time_policy.weekday_limits = None
            out_time_policy.allowed_windows = []

    return AgentHeartbeatResponse(
        changed=True,
        policy_version=server_policy_version,
        today_active_seconds=today_active_seconds,
        mtd_active_seconds=mtd_active_seconds,
        server_time=now,
        controls=out_controls,
        time_policy=out_time_policy,
        family_security=family_security,
    )


@router.post("/local-override")
async def sync_local_parent_override(
    payload: AgentLocalOverrideRequest,
    device: Dict[str, Any] = Depends(get_current_device),
    db=Depends(get_db),
):
    """Syncs local offline/hotkey parent actions (PIN-verified on PC) up to Server."""
    now = utc_now()
    set_fields: Dict[str, Any] = {"updated_at": now}

    if payload.set_monitoring_enabled is not None:
        set_fields["controls.monitoring_enabled"] = payload.set_monitoring_enabled
        if payload.set_monitoring_enabled is False:
            set_fields["controls.force_lock_screen"] = False
            set_fields["controls.network_blocked"] = False
    if payload.unlock_force_lock:
        set_fields["controls.force_lock_screen"] = False
    if payload.unblock_network:
        set_fields["controls.network_blocked"] = False
    if payload.start_session_minutes is not None and payload.start_session_minutes > 0:
        set_fields["time_policy.mode"] = "session"
        set_fields["time_policy.session_limit_minutes"] = payload.start_session_minutes
        set_fields["time_policy.session_started_at"] = now
        set_fields["time_policy.session_id"] = str(uuid.uuid4())
        set_fields["controls.force_lock_screen"] = False
        set_fields["controls.time_limit_enabled"] = True
    if payload.add_bonus_minutes > 0:
        tp = device.get("time_policy") or {}
        current_bonus = (
            int(tp.get("bonus_minutes_today", 0))
            if tp.get("bonus_minutes_date") == payload.date
            else 0
        )
        set_fields["time_policy.bonus_minutes_date"] = payload.date
        set_fields["time_policy.bonus_minutes_today"] = current_bonus + payload.add_bonus_minutes

    updated = await db["devices"].find_one_and_update(
        {"_id": device["_id"]},
        {"$set": set_fields, "$inc": {"policy_version": 1}},
        return_document=ReturnDocument.AFTER,
    )

    await db["software_events"].insert_one(
        {
            "family_id": device["family_id"],
            "device_id": str(device["_id"]),
            "timestamp": now,
            "event_type": "offline_unlock_success",
            "software_name": "Local Parent Control Menu",
            "version": "",
            "publisher": "Parent PIN Verified",
            "installer_path": "",
            "note": payload.note or "Phụ huynh mở khóa / điều chỉnh trực tiếp tại máy bằng Mã PIN",
        }
    )

    return {
        "ok": True,
        "policy_version": int(updated.get("policy_version", 1)),
    }


@router.post("/logs/batch")
async def upload_logs_batch(
    payload: AgentLogBatchRequest,
    device: Dict[str, Any] = Depends(get_current_device),
    db=Depends(get_db),
):
    device_id_str = str(device["_id"])
    family_id_str = device["family_id"]
    raw_controls = device.get("controls") or {}
    monitoring_enabled = bool(raw_controls.get("monitoring_enabled", True))
    web_history_enabled = bool(raw_controls.get("web_history_enabled", True))
    accepted_web = 0
    accepted_sw = 0

    if payload.web_histories and monitoring_enabled and web_history_enabled:
        docs = []
        for item in payload.web_histories:
            d: Dict[str, Any] = {
                "family_id": family_id_str,
                "device_id": device_id_str,
                "visited_at": item.visited_at,
                "browser": item.browser.lower().strip(),
                "url": item.url.strip(),
                "domain": item.domain.lower().strip(),
                "title": (item.title or "").strip(),
                "is_incognito_dns": item.is_incognito_dns,
            }
            if item.event_uid:
                d["event_uid"] = f"{device_id_str}:{item.event_uid}"
            docs.append(d)
        try:
            res = await db["web_histories"].insert_many(docs, ordered=False)
            accepted_web = len(res.inserted_ids)
        except BulkWriteError as bwe:
            accepted_web = bwe.details.get("nInserted", 0)

    if payload.software_events and monitoring_enabled:
        docs = []
        for item in payload.software_events:
            d = {
                "family_id": family_id_str,
                "device_id": device_id_str,
                "timestamp": item.timestamp,
                "event_type": item.event_type,
                "software_name": item.software_name.strip(),
                "version": (item.version or "").strip(),
                "publisher": (item.publisher or "").strip(),
                "installer_path": (item.installer_path or "").strip(),
                "note": (item.note or "").strip(),
            }
            if item.event_uid:
                d["event_uid"] = f"{device_id_str}:{item.event_uid}"
            docs.append(d)
        try:
            res = await db["software_events"].insert_many(docs, ordered=False)
            accepted_sw = len(res.inserted_ids)
        except BulkWriteError as bwe:
            accepted_sw = bwe.details.get("nInserted", 0)

    return {
        "ok": True,
        "accepted_web": accepted_web,
        "accepted_software": accepted_sw,
    }
