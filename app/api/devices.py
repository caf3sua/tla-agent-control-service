import re
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from bson import ObjectId
from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import generate_pairing_code, get_user_family, utc_now
from app.models.schemas import (
    BonusTimeRequest,
    DeviceControlsModel,
    DeviceControlsUpdateRequest,
    DeviceOut,
    DeviceRenameRequest,
    PairingCodeCreateRequest,
    PairingCodeOut,
    ReportedStateOut,
    StartSessionRequest,
    TimePolicyModel,
    TimePolicyUpdateRequest,
)

router = APIRouter(prefix="/devices", tags=["Devices"])

WEEKDAY_KEYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def _device_local_now(time_policy: Dict[str, Any], now_utc: datetime) -> datetime:
    offset_min = int(time_policy.get("timezone_offset_minutes", 420))
    return now_utc + timedelta(minutes=offset_min)


def compute_effective_daily_limit(time_policy: Dict[str, Any], now_utc: datetime) -> int:
    local_dt = _device_local_now(time_policy, now_utc)
    today_str = local_dt.strftime("%Y-%m-%d")
    weekday_key = WEEKDAY_KEYS[local_dt.weekday()]

    weekday_limits = time_policy.get("weekday_limits") or {}
    if weekday_key in weekday_limits and weekday_limits[weekday_key] is not None:
        base_limit = int(weekday_limits[weekday_key])
    else:
        base_limit = int(time_policy.get("daily_limit_minutes", 120))

    bonus = 0
    if time_policy.get("bonus_minutes_date") == today_str:
        bonus = int(time_policy.get("bonus_minutes_today", 0))

    return max(0, base_limit + bonus)


def serialize_device(
    doc: Dict[str, Any],
    now_utc: datetime,
    today_seconds: int = 0,
    mtd_seconds: int = 0,
) -> DeviceOut:
    settings = get_settings()
    last_seen: Optional[datetime] = doc.get("last_seen_at")
    is_online = False
    if last_seen is not None:
        delta = (now_utc - last_seen).total_seconds()
        is_online = delta <= settings.DEVICE_ONLINE_THRESHOLD_SECONDS

    controls_raw = doc.get("controls") or {}
    time_policy_raw = doc.get("time_policy") or {}
    reported_raw = doc.get("reported_state") or {}

    return DeviceOut(
        id=str(doc["_id"]),
        family_id=doc["family_id"],
        name=doc.get("name", doc.get("hostname", "PC")),
        hostname=doc.get("hostname", ""),
        os_version=doc.get("os_version", "Windows"),
        agent_version=doc.get("agent_version", "1.0.0"),
        is_online=is_online,
        last_seen_at=last_seen,
        policy_version=int(doc.get("policy_version", 1)),
        controls=DeviceControlsModel(**controls_raw),
        time_policy=TimePolicyModel(**time_policy_raw),
        reported_state=ReportedStateOut(**reported_raw),
        today_active_seconds=today_seconds,
        mtd_active_seconds=mtd_seconds,
        effective_daily_limit_minutes=compute_effective_daily_limit(time_policy_raw, now_utc),
        created_at=doc.get("created_at"),
    )


async def _get_family_device_or_404(device_id: str, family_id: str, db) -> Dict[str, Any]:
    if not ObjectId.is_valid(device_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="ID thiết bị không hợp lệ")
    doc = await db["devices"].find_one({"_id": ObjectId(device_id), "family_id": family_id})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy máy tính này")
    return doc


async def _get_usage_map_for_devices(
    device_docs: List[Dict[str, Any]],
    now_utc: datetime,
    db,
) -> Dict[str, tuple[int, int]]:
    if not device_docs:
        return {}

    device_ids = [str(d["_id"]) for d in device_docs]
    device_today_map: Dict[str, tuple[str, str]] = {}
    months_needed: set[str] = set()

    for d in device_docs:
        local_dt = _device_local_now(d.get("time_policy") or {}, now_utc)
        t_str = local_dt.strftime("%Y-%m-%d")
        m_str = local_dt.strftime("%Y-%m")
        device_today_map[str(d["_id"])] = (t_str, m_str)
        months_needed.add(m_str)

    cursor = db["daily_usage"].find(
        {"device_id": {"$in": device_ids}, "month": {"$in": list(months_needed)}}
    )
    rows = await cursor.to_list(length=5000)

    today_acc: Dict[str, int] = {did: 0 for did in device_ids}
    mtd_acc: Dict[str, int] = {did: 0 for did in device_ids}

    for r in rows:
        did = r["device_id"]
        t_str, m_str = device_today_map.get(did, ("", ""))
        sec = int(r.get("active_seconds", 0))
        if r.get("month") == m_str:
            mtd_acc[did] = mtd_acc.get(did, 0) + sec
        if r.get("date") == t_str:
            today_acc[did] = sec

    return {did: (today_acc[did], mtd_acc[did]) for did in device_ids}


# ---------------- Pairing Codes ----------------

@router.post("/pairing-code", response_model=PairingCodeOut, status_code=status.HTTP_201_CREATED)
async def create_pairing_code(
    payload: PairingCodeCreateRequest,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    now = utc_now()
    expires_at = now + timedelta(minutes=15)

    for _ in range(10):
        code = generate_pairing_code(6)
        existing = await db["pairing_codes"].find_one({"code": code})
        if not existing:
            break
    else:
        raise HTTPException(status_code=500, detail="Không thể sinh mã ghép nối, vui lòng thử lại")

    doc = {
        "family_id": family_id_str,
        "code": code,
        "expected_device_name": payload.expected_device_name.strip(),
        "expires_at": expires_at,
        "used": False,
        "device_id": None,
        "created_at": now,
    }
    await db["pairing_codes"].insert_one(doc)
    return PairingCodeOut(**doc)


@router.get("/pairing-codes", response_model=List[PairingCodeOut])
async def list_pairing_codes(
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    now = utc_now()
    cursor = (
        db["pairing_codes"]
        .find({"family_id": family_id_str, "expires_at": {"$gt": now}})
        .sort("created_at", -1)
    )
    docs = await cursor.to_list(length=20)
    return [PairingCodeOut(**d) for d in docs]


# ---------------- Device List & Controls ----------------

@router.get("", response_model=List[DeviceOut])
async def list_devices(
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    now = utc_now()
    docs = await db["devices"].find({"family_id": family_id_str}).sort("created_at", 1).to_list(length=100)
    usage_map = await _get_usage_map_for_devices(docs, now, db)
    return [
        serialize_device(d, now, *usage_map.get(str(d["_id"]), (0, 0)))
        for d in docs
    ]


@router.get("/{device_id}", response_model=DeviceOut)
async def get_device(
    device_id: str,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    now = utc_now()
    doc = await _get_family_device_or_404(device_id, family_id_str, db)
    usage_map = await _get_usage_map_for_devices([doc], now, db)
    return serialize_device(doc, now, *usage_map.get(str(doc["_id"]), (0, 0)))


@router.patch("/{device_id}", response_model=DeviceOut)
async def rename_device(
    device_id: str,
    payload: DeviceRenameRequest,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    doc = await _get_family_device_or_404(device_id, family_id_str, db)
    now = utc_now()
    await db["devices"].update_one(
        {"_id": doc["_id"]},
        {"$set": {"name": payload.name.strip(), "updated_at": now}},
    )
    updated = await db["devices"].find_one({"_id": doc["_id"]})
    usage_map = await _get_usage_map_for_devices([updated], now, db)
    return serialize_device(updated, now, *usage_map.get(str(updated["_id"]), (0, 0)))


@router.patch("/{device_id}/controls", response_model=DeviceOut)
async def update_device_controls(
    device_id: str,
    payload: DeviceControlsUpdateRequest,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    doc = await _get_family_device_or_404(device_id, family_id_str, db)
    now = utc_now()

    set_fields: Dict[str, Any] = {"updated_at": now}
    if payload.monitoring_enabled is not None:
        set_fields["controls.monitoring_enabled"] = payload.monitoring_enabled
        # When switching to Inactive mode, clear force lock and network block immediately
        if payload.monitoring_enabled is False:
            set_fields["controls.force_lock_screen"] = False
            set_fields["controls.network_blocked"] = False
    if payload.web_history_enabled is not None:
        set_fields["controls.web_history_enabled"] = payload.web_history_enabled
    if payload.time_limit_enabled is not None:
        set_fields["controls.time_limit_enabled"] = payload.time_limit_enabled
    if payload.force_lock_screen is not None:
        set_fields["controls.force_lock_screen"] = payload.force_lock_screen
    if payload.network_blocked is not None:
        set_fields["controls.network_blocked"] = payload.network_blocked
    if payload.software_install_policy is not None:
        set_fields["controls.software_install_policy"] = payload.software_install_policy

    await db["devices"].update_one(
        {"_id": doc["_id"]},
        {"$set": set_fields, "$inc": {"policy_version": 1}},
    )
    updated = await db["devices"].find_one({"_id": doc["_id"]})
    usage_map = await _get_usage_map_for_devices([updated], now, db)
    return serialize_device(updated, now, *usage_map.get(str(updated["_id"]), (0, 0)))


@router.patch("/{device_id}/time-policy", response_model=DeviceOut)
async def update_device_time_policy(
    device_id: str,
    payload: TimePolicyUpdateRequest,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    doc = await _get_family_device_or_404(device_id, family_id_str, db)
    now = utc_now()

    set_fields: Dict[str, Any] = {"updated_at": now}
    if payload.mode is not None:
        set_fields["time_policy.mode"] = payload.mode
        # When switching into session mode with no active session yet, initialize a fresh session immediately
        if payload.mode == "session" and not (doc.get("time_policy") or {}).get("session_started_at"):
            set_fields["time_policy.session_started_at"] = now
            set_fields["time_policy.session_id"] = str(uuid.uuid4())
    if payload.daily_limit_minutes is not None:
        set_fields["time_policy.daily_limit_minutes"] = payload.daily_limit_minutes
    if payload.weekday_limits is not None:
        set_fields["time_policy.weekday_limits"] = payload.weekday_limits
    if payload.allowed_windows is not None:
        set_fields["time_policy.allowed_windows"] = [w.model_dump() for w in payload.allowed_windows]
    if payload.warning_minutes_before is not None:
        set_fields["time_policy.warning_minutes_before"] = payload.warning_minutes_before
    if payload.voice_warning_enabled is not None:
        set_fields["time_policy.voice_warning_enabled"] = payload.voice_warning_enabled
    if payload.session_limit_minutes is not None:
        set_fields["time_policy.session_limit_minutes"] = payload.session_limit_minutes
    if payload.timezone_offset_minutes is not None:
        set_fields["time_policy.timezone_offset_minutes"] = payload.timezone_offset_minutes

    await db["devices"].update_one(
        {"_id": doc["_id"]},
        {"$set": set_fields, "$inc": {"policy_version": 1}},
    )
    updated = await db["devices"].find_one({"_id": doc["_id"]})
    usage_map = await _get_usage_map_for_devices([updated], now, db)
    return serialize_device(updated, now, *usage_map.get(str(updated["_id"]), (0, 0)))


@router.post("/{device_id}/start-session", response_model=DeviceOut)
async def start_new_session(
    device_id: str,
    payload: StartSessionRequest,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    doc = await _get_family_device_or_404(device_id, family_id_str, db)
    now = utc_now()

    set_fields: Dict[str, Any] = {
        "time_policy.session_limit_minutes": payload.duration_minutes,
        "time_policy.session_started_at": now,
        "time_policy.session_id": str(uuid.uuid4()),
        "controls.force_lock_screen": False,
        "controls.time_limit_enabled": True,
        "updated_at": now,
    }
    if payload.switch_to_session_mode:
        set_fields["time_policy.mode"] = "session"

    await db["devices"].update_one(
        {"_id": doc["_id"]},
        {"$set": set_fields, "$inc": {"policy_version": 1}},
    )
    updated = await db["devices"].find_one({"_id": doc["_id"]})
    usage_map = await _get_usage_map_for_devices([updated], now, db)
    return serialize_device(updated, now, *usage_map.get(str(updated["_id"]), (0, 0)))


@router.post("/{device_id}/bonus-time", response_model=DeviceOut)
async def update_bonus_time(
    device_id: str,
    payload: BonusTimeRequest,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    doc = await _get_family_device_or_404(device_id, family_id_str, db)
    now = utc_now()
    tp = doc.get("time_policy") or {}
    today_str = _device_local_now(tp, now).strftime("%Y-%m-%d")

    current_bonus = int(tp.get("bonus_minutes_today", 0)) if tp.get("bonus_minutes_date") == today_str else 0
    new_bonus = 0 if payload.reset else (current_bonus + payload.add_minutes)

    await db["devices"].update_one(
        {"_id": doc["_id"]},
        {
            "$set": {
                "time_policy.bonus_minutes_date": today_str,
                "time_policy.bonus_minutes_today": new_bonus,
                "updated_at": now,
            },
            "$inc": {"policy_version": 1},
        },
    )
    updated = await db["devices"].find_one({"_id": doc["_id"]})
    usage_map = await _get_usage_map_for_devices([updated], now, db)
    return serialize_device(updated, now, *usage_map.get(str(updated["_id"]), (0, 0)))


@router.delete("/{device_id}")
async def delete_device(
    device_id: str,
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    doc = await _get_family_device_or_404(device_id, family_id_str, db)
    did_str = str(doc["_id"])

    await db["devices"].delete_one({"_id": doc["_id"]})
    await db["daily_usage"].delete_many({"device_id": did_str})
    await db["web_histories"].delete_many({"device_id": did_str})
    await db["software_events"].delete_many({"device_id": did_str})
    return {"ok": True}


# ---------------- Reports: Usage, Web History, Software Events ----------------

@router.get("/{device_id}/usage")
async def get_device_usage(
    device_id: str,
    month: Optional[str] = Query(default=None, pattern=r"^\d{4}-\d{2}$"),
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    doc = await _get_family_device_or_404(device_id, family_id_str, db)
    now = utc_now()
    local_dt = _device_local_now(doc.get("time_policy") or {}, now)
    today_str = local_dt.strftime("%Y-%m-%d")
    target_month = month or local_dt.strftime("%Y-%m")

    rows = (
        await db["daily_usage"]
        .find({"device_id": str(doc["_id"]), "month": target_month})
        .sort("date", 1)
        .to_list(length=35)
    )

    days = [
        {
            "date": r["date"],
            "active_seconds": int(r.get("active_seconds", 0)),
            "idle_seconds": int(r.get("idle_seconds", 0)),
            "updated_at": r.get("updated_at"),
        }
        for r in rows
    ]
    total_month_seconds = sum(d["active_seconds"] for d in days)
    today_row = next((d for d in days if d["date"] == today_str), None)
    today_seconds = today_row["active_seconds"] if today_row else 0
    if target_month != local_dt.strftime("%Y-%m"):
        t_doc = await db["daily_usage"].find_one({"device_id": str(doc["_id"]), "date": today_str})
        today_seconds = int(t_doc.get("active_seconds", 0)) if t_doc else 0

    return {
        "device_id": str(doc["_id"]),
        "month": target_month,
        "today_date": today_str,
        "today_active_seconds": today_seconds,
        "month_active_seconds": total_month_seconds,
        "days": days,
    }


@router.get("/{device_id}/web-history")
async def get_device_web_history(
    device_id: str,
    search: Optional[str] = Query(default=None, max_length=120),
    browser: Optional[str] = Query(default=None, max_length=32),
    incognito_only: bool = Query(default=False),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=50, ge=1, le=200),
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    doc = await _get_family_device_or_404(device_id, family_id_str, db)

    query: Dict[str, Any] = {"device_id": str(doc["_id"])}
    if browser:
        query["browser"] = browser.lower()
    if incognito_only:
        query["is_incognito_dns"] = True
    if search and search.strip():
        escaped = re.escape(search.strip())
        query["$or"] = [
            {"domain": {"$regex": escaped, "$options": "i"}},
            {"title": {"$regex": escaped, "$options": "i"}},
            {"url": {"$regex": escaped, "$options": "i"}},
        ]

    total = await db["web_histories"].count_documents(query)
    skip = (page - 1) * limit
    items_raw = (
        await db["web_histories"]
        .find(query)
        .sort("visited_at", -1)
        .skip(skip)
        .limit(limit)
        .to_list(length=limit)
    )

    items = [
        {
            "id": str(it["_id"]),
            "visited_at": it.get("visited_at"),
            "browser": it.get("browser", ""),
            "url": it.get("url", ""),
            "domain": it.get("domain", ""),
            "title": it.get("title", ""),
            "is_incognito_dns": bool(it.get("is_incognito_dns", False)),
        }
        for it in items_raw
    ]
    return {"total": total, "page": page, "limit": limit, "items": items}


@router.get("/{device_id}/software-events")
async def get_device_software_events(
    device_id: str,
    event_type: Optional[str] = Query(default=None, max_length=64),
    search: Optional[str] = Query(default=None, max_length=120),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=50, ge=1, le=200),
    family: Dict[str, Any] = Depends(get_user_family),
    db=Depends(get_db),
):
    family_id_str = str(family["_id"])
    doc = await _get_family_device_or_404(device_id, family_id_str, db)

    query: Dict[str, Any] = {"device_id": str(doc["_id"])}
    if event_type:
        query["event_type"] = event_type
    if search and search.strip():
        escaped = re.escape(search.strip())
        query["$or"] = [
            {"software_name": {"$regex": escaped, "$options": "i"}},
            {"publisher": {"$regex": escaped, "$options": "i"}},
            {"note": {"$regex": escaped, "$options": "i"}},
        ]

    total = await db["software_events"].count_documents(query)
    skip = (page - 1) * limit
    items_raw = (
        await db["software_events"]
        .find(query)
        .sort("timestamp", -1)
        .skip(skip)
        .limit(limit)
        .to_list(length=limit)
    )

    items = [
        {
            "id": str(it["_id"]),
            "timestamp": it.get("timestamp"),
            "event_type": it.get("event_type", ""),
            "software_name": it.get("software_name", ""),
            "version": it.get("version", ""),
            "publisher": it.get("publisher", ""),
            "installer_path": it.get("installer_path", ""),
            "note": it.get("note", ""),
        }
        for it in items_raw
    ]
    return {"total": total, "page": page, "limit": limit, "items": items}
