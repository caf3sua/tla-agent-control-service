import asyncio
from datetime import datetime, timezone
from typing import Optional

import bcrypt
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import ASCENDING, DESCENDING

from app.core.config import get_settings

# Event-loop-aware cache for Vercel Python Serverless compatibility
_cached_loop: Optional[asyncio.AbstractEventLoop] = None
_cached_client: Optional[AsyncIOMotorClient] = None
_initialized_loops: set[int] = set()
_init_lock: Optional[asyncio.Lock] = None
_init_lock_loop_id: Optional[int] = None


def _get_motor_client() -> AsyncIOMotorClient:
    global _cached_loop, _cached_client
    current_loop = asyncio.get_running_loop()
    if _cached_client is None or _cached_loop is not current_loop or current_loop.is_closed():
        settings = get_settings()
        _cached_client = AsyncIOMotorClient(
            settings.MONGODB_URI,
            maxPoolSize=10,
            minPoolSize=0,
            serverSelectionTimeoutMS=8000,
            connectTimeoutMS=8000,
            tz_aware=True,
        )
        _cached_loop = current_loop
    return _cached_client


def _get_init_lock() -> asyncio.Lock:
    global _init_lock, _init_lock_loop_id
    loop_id = id(asyncio.get_running_loop())
    if _init_lock is None or _init_lock_loop_id != loop_id:
        _init_lock = asyncio.Lock()
        _init_lock_loop_id = loop_id
    return _init_lock


async def ensure_db_initialized(db: AsyncIOMotorDatabase) -> None:
    loop_id = id(asyncio.get_running_loop())
    if loop_id in _initialized_loops:
        return

    lock = _get_init_lock()
    async with lock:
        if loop_id in _initialized_loops:
            return

        # 1. Users indexes
        await db["users"].create_index([("username", ASCENDING)], unique=True, sparse=True)
        await db["users"].create_index([("email", ASCENDING)], unique=True, sparse=True)
        await db["users"].create_index([("google_sub", ASCENDING)], unique=True, sparse=True)

        # 2. Families indexes
        await db["families"].create_index([("owner_id", ASCENDING)])
        await db["families"].create_index([("members.user_id", ASCENDING)])

        # 3. Pairing codes indexes (TTL auto-cleanup on expires_at)
        await db["pairing_codes"].create_index([("code", ASCENDING)], unique=True)
        await db["pairing_codes"].create_index([("expires_at", ASCENDING)], expireAfterSeconds=0)
        await db["pairing_codes"].create_index([("family_id", ASCENDING)])

        # 4. Devices indexes
        await db["devices"].create_index([("family_id", ASCENDING)])
        await db["devices"].create_index([("token_hash", ASCENDING)], unique=True)

        # 5. Daily usage indexes
        await db["daily_usage"].create_index(
            [("device_id", ASCENDING), ("date", ASCENDING)], unique=True
        )
        await db["daily_usage"].create_index([("device_id", ASCENDING), ("month", ASCENDING)])

        # 6. Web histories indexes
        await db["web_histories"].create_index([("device_id", ASCENDING), ("visited_at", DESCENDING)])
        await db["web_histories"].create_index([("family_id", ASCENDING), ("visited_at", DESCENDING)])
        await db["web_histories"].create_index([("event_uid", ASCENDING)], unique=True, sparse=True)

        # 7. Software events indexes
        await db["software_events"].create_index([("device_id", ASCENDING), ("timestamp", DESCENDING)])
        await db["software_events"].create_index([("family_id", ASCENDING), ("timestamp", DESCENDING)])
        await db["software_events"].create_index([("event_uid", ASCENDING)], unique=True, sparse=True)

        # 8. Seed or sync Default Admin Account from environment variables
        settings = get_settings()
        admin_username = (settings.ADMIN_USERNAME or "").strip().lower()
        if admin_username and settings.ADMIN_PASSWORD:
            raw_pw = settings.ADMIN_PASSWORD.encode("utf-8")[:72]
            existing_admin = await db["users"].find_one({"username": admin_username})
            if not existing_admin:
                pw_hash = bcrypt.hashpw(raw_pw, bcrypt.gensalt()).decode("utf-8")
                now = datetime.now(timezone.utc)
                await db["users"].insert_one(
                    {
                        "username": admin_username,
                        "password_hash": pw_hash,
                        "password_customized": False,
                        "auth_providers": ["local"],
                        "role": "admin",
                        "full_name": "System Administrator",
                        "is_active": True,
                        "created_at": now,
                        "last_login_at": None,
                    }
                )
            elif not existing_admin.get("password_customized", False):
                current_hash = (existing_admin.get("password_hash") or "").encode("utf-8")
                if not current_hash or not bcrypt.checkpw(raw_pw, current_hash):
                    new_hash = bcrypt.hashpw(raw_pw, bcrypt.gensalt()).decode("utf-8")
                    await db["users"].update_one(
                        {"_id": existing_admin["_id"]},
                        {"$set": {"password_hash": new_hash, "role": "admin", "is_active": True}},
                    )

        _initialized_loops.add(loop_id)


async def get_db() -> AsyncIOMotorDatabase:
    settings = get_settings()
    client = _get_motor_client()
    db = client[settings.DB_NAME]
    await ensure_db_initialized(db)
    return db
