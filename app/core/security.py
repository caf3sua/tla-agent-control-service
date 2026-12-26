import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import bcrypt
import jwt
from bson import ObjectId
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import get_settings
from app.core.database import get_db

bearer_scheme = HTTPBearer(auto_error=False)

PIN_PBKDF2_ITERATIONS = 100_000


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------- Password Hashing (bcrypt) ----------------

def hash_password(password: str) -> str:
    pw_bytes = password.encode("utf-8")[:72]
    return bcrypt.hashpw(pw_bytes, bcrypt.gensalt()).decode("utf-8")


def verify_password(plain_password: str, password_hash: Optional[str]) -> bool:
    if not password_hash:
        return False
    try:
        pw_bytes = plain_password.encode("utf-8")[:72]
        return bcrypt.checkpw(pw_bytes, password_hash.encode("utf-8"))
    except Exception:
        return False


# ---------------- Master PIN Hashing (Cross-platform PBKDF2-HMAC-SHA256) ----------------
# Format: pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
# Directly verifiable offline in C# (.NET 8) via Rfc2898DeriveBytes.Pbkdf2(..., HashAlgorithmName.SHA256)

def hash_master_pin(pin: str) -> str:
    salt_bytes = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        pin.encode("utf-8"),
        salt_bytes,
        PIN_PBKDF2_ITERATIONS,
        dklen=32,
    )
    return f"pbkdf2_sha256${PIN_PBKDF2_ITERATIONS}${salt_bytes.hex()}${dk.hex()}"


def verify_master_pin(pin: str, stored_hash: Optional[str]) -> bool:
    if not stored_hash:
        return False
    try:
        parts = stored_hash.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt_bytes = bytes.fromhex(parts[2])
        expected_hex = parts[3].lower()
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            pin.encode("utf-8"),
            salt_bytes,
            iterations,
            dklen=32,
        )
        return hmac.compare_digest(dk.hex().lower(), expected_hex)
    except Exception:
        return False


# ---------------- Device Secret Token ----------------

def generate_device_token() -> tuple[str, str]:
    raw_token = secrets.token_urlsafe(40)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    return raw_token, token_hash


def hash_device_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_pairing_code(length: int = 6) -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # Excludes 0/O/1/I
    return "".join(secrets.choice(alphabet) for _ in range(length))


# ---------------- JWT Access Token ----------------

def create_access_token(user_id: str, role: str, extra: Optional[Dict[str, Any]] = None) -> str:
    settings = get_settings()
    now = utc_now()
    payload: Dict[str, Any] = {
        "sub": user_id,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.JWT_EXPIRE_MINUTES)).timestamp()),
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> Dict[str, Any]:
    settings = get_settings()
    try:
        return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Phiên đăng nhập đã hết hạn")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token không hợp lệ")


# ---------------- FastAPI Dependencies ----------------

async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db=Depends(get_db),
) -> Dict[str, Any]:
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Chưa đăng nhập")

    payload = decode_access_token(credentials.credentials)
    user_id = payload.get("sub")
    if not user_id or not ObjectId.is_valid(user_id):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token không hợp lệ")

    user = await db["users"].find_one({"_id": ObjectId(user_id)})
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Tài khoản không tồn tại")
    if not user.get("is_active", True):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tài khoản đã bị khóa")

    return user


async def get_current_admin(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Yêu cầu quyền Quản trị viên (Admin)")
    return user


def user_can_access_family(user: Dict[str, Any], family: Dict[str, Any]) -> bool:
    if user.get("role") == "admin":
        return True
    uid = str(user["_id"])
    if family.get("owner_id") == uid:
        return True
    return any(m.get("user_id") == uid for m in family.get("members", []))


def user_can_manage_family_members(user: Dict[str, Any], family: Dict[str, Any]) -> bool:
    if user.get("role") == "admin":
        return True
    uid = str(user["_id"])
    if family.get("owner_id") == uid:
        return True
    return any(
        m.get("user_id") == uid and m.get("role") == "owner"
        for m in family.get("members", [])
    )


async def resolve_optional_user_family(
    user: Dict[str, Any],
    db,
    x_family_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    user_id_str = str(user["_id"])

    if x_family_id and ObjectId.is_valid(x_family_id.strip()):
        requested = await db["families"].find_one({"_id": ObjectId(x_family_id.strip())})
        if requested:
            if not user_can_access_family(user, requested):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Tài khoản của bạn chưa được gán quyền quản lý Gia đình này",
                )
            return requested

    family = await db["families"].find_one(
        {
            "$or": [
                {"owner_id": user_id_str},
                {"members.user_id": user_id_str},
            ]
        },
        sort=[("created_at", 1)],
    )
    if family:
        return family

    if user.get("role") == "admin":
        return await db["families"].find_one({}, sort=[("created_at", 1)])

    return None


async def get_user_family(
    user: Dict[str, Any] = Depends(get_current_user),
    x_family_id: Optional[str] = Header(default=None, alias="X-Family-Id"),
    db=Depends(get_db),
) -> Dict[str, Any]:
    family = await resolve_optional_user_family(user, db, x_family_id)
    if not family:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bạn chưa được gán vào Gia đình nào. Vui lòng khởi tạo hoặc nhờ Admin gán Gia đình.",
        )
    return family


async def get_current_device(
    x_device_token: Optional[str] = Header(default=None, alias="X-Device-Token"),
    db=Depends(get_db),
) -> Dict[str, Any]:
    if not x_device_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Thiếu X-Device-Token")

    token_hash = hash_device_token(x_device_token.strip())
    device = await db["devices"].find_one({"token_hash": token_hash})
    if not device:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Device Token không hợp lệ hoặc thiết bị đã bị xóa")
    return device
