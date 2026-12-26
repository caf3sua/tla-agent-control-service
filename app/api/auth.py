import asyncio
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token as google_id_token
from pymongo.errors import DuplicateKeyError

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    utc_now,
    verify_password,
)
from app.models.schemas import (
    AuthTokenResponse,
    ChangePasswordRequest,
    GoogleLoginRequest,
    LoginRequest,
    RegisterRequest,
    UserOut,
)

router = APIRouter(prefix="/auth", tags=["Auth"])


async def build_user_out(user_doc: Dict[str, Any], db) -> UserOut:
    user_id_str = str(user_doc["_id"])
    member_query = {
        "$or": [
            {"owner_id": user_id_str},
            {"members.user_id": user_id_str},
        ]
    }
    direct_count = await db["families"].count_documents(member_query)
    family = await db["families"].find_one(member_query, {"_id": 1}, sort=[("created_at", 1)])
    if not family and user_doc.get("role") == "admin":
        family = await db["families"].find_one({}, {"_id": 1}, sort=[("created_at", 1)])

    return UserOut(
        id=user_id_str,
        username=user_doc.get("username"),
        email=user_doc.get("email"),
        full_name=user_doc.get("full_name") or user_doc.get("username") or "Parent",
        avatar_url=user_doc.get("avatar_url"),
        role=user_doc.get("role", "parent"),
        auth_providers=user_doc.get("auth_providers", ["local"]),
        is_active=user_doc.get("is_active", True),
        has_family=family is not None,
        family_id=str(family["_id"]) if family else None,
        managed_family_count=direct_count,
        created_at=user_doc.get("created_at"),
    )


@router.post("/login", response_model=AuthTokenResponse)
async def login(payload: LoginRequest, db=Depends(get_db)):
    identifier = payload.username.strip().lower()
    user = await db["users"].find_one(
        {"$or": [{"username": identifier}, {"email": identifier}]}
    )
    if not user or not verify_password(payload.password, user.get("password_hash")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sai tên đăng nhập hoặc mật khẩu",
        )
    if not user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tài khoản đã bị khóa",
        )

    await db["users"].update_one(
        {"_id": user["_id"]},
        {"$set": {"last_login_at": utc_now()}},
    )
    user_out = await build_user_out(user, db)
    token = create_access_token(user_out.id, user_out.role)
    return AuthTokenResponse(access_token=token, user=user_out)


@router.post("/register", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED)
async def register(payload: RegisterRequest, db=Depends(get_db)):
    username = payload.username.strip().lower()
    email: Optional[str] = payload.email.strip().lower() if payload.email else None

    doc: Dict[str, Any] = {
        "username": username,
        "password_hash": hash_password(payload.password),
        "full_name": payload.full_name.strip(),
        "auth_providers": ["local"],
        "role": "parent",
        "is_active": True,
        "created_at": utc_now(),
        "last_login_at": utc_now(),
    }
    if email:
        doc["email"] = email

    try:
        res = await db["users"].insert_one(doc)
        doc["_id"] = res.inserted_id
    except DuplicateKeyError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Tên đăng nhập hoặc email đã được sử dụng",
        )

    user_out = await build_user_out(doc, db)
    token = create_access_token(user_out.id, user_out.role)
    return AuthTokenResponse(access_token=token, user=user_out)


@router.post("/google", response_model=AuthTokenResponse)
async def google_login(payload: GoogleLoginRequest, db=Depends(get_db)):
    settings = get_settings()
    if not settings.GOOGLE_CLIENT_ID:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GOOGLE_CLIENT_ID chưa được cấu hình trên Server",
        )

    def _verify_google_token() -> Dict[str, Any]:
        return google_id_token.verify_oauth2_token(
            payload.id_token,
            google_requests.Request(),
            settings.GOOGLE_CLIENT_ID,
            clock_skew_in_seconds=120,
        )

    try:
        idinfo = await asyncio.to_thread(_verify_google_token)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Xác thực Google không hợp lệ: {exc}",
        )

    google_sub = idinfo.get("sub")
    email = (idinfo.get("email") or "").strip().lower()
    email_verified = idinfo.get("email_verified", False)
    full_name = idinfo.get("name") or (email.split("@")[0] if email else "Google Parent")
    picture = idinfo.get("picture")

    if not google_sub or not email or not email_verified:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Tài khoản Google chưa xác minh email",
        )

    user = await db["users"].find_one(
        {"$or": [{"google_sub": google_sub}, {"email": email}]}
    )
    now = utc_now()

    if user:
        if not user.get("is_active", True):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Tài khoản đã bị khóa",
            )
        providers = list(set(user.get("auth_providers", []) + ["google"]))
        updates: Dict[str, Any] = {
            "google_sub": google_sub,
            "email": email,
            "auth_providers": providers,
            "last_login_at": now,
        }
        if picture and not user.get("avatar_url"):
            updates["avatar_url"] = picture
        await db["users"].update_one({"_id": user["_id"]}, {"$set": updates})
        user.update(updates)
    else:
        new_user = {
            "email": email,
            "google_sub": google_sub,
            "full_name": full_name,
            "avatar_url": picture,
            "auth_providers": ["google"],
            "role": "parent",
            "is_active": True,
            "created_at": now,
            "last_login_at": now,
        }
        res = await db["users"].insert_one(new_user)
        new_user["_id"] = res.inserted_id
        user = new_user

    user_out = await build_user_out(user, db)
    token = create_access_token(user_out.id, user_out.role)
    return AuthTokenResponse(access_token=token, user=user_out)


@router.get("/me", response_model=UserOut)
async def get_me(user: Dict[str, Any] = Depends(get_current_user), db=Depends(get_db)):
    return await build_user_out(user, db)


@router.post("/change-password")
async def change_password(
    payload: ChangePasswordRequest,
    user: Dict[str, Any] = Depends(get_current_user),
    db=Depends(get_db),
):
    if user.get("password_hash") and not verify_password(
        payload.current_password, user.get("password_hash")
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mật khẩu hiện tại không đúng",
        )
    providers = list(set(user.get("auth_providers", []) + ["local"]))
    await db["users"].update_one(
        {"_id": user["_id"]},
        {
            "$set": {
                "password_hash": hash_password(payload.new_password),
                "password_customized": True,
                "auth_providers": providers,
            }
        },
    )
    return {"ok": True, "message": "Đổi mật khẩu thành công"}
