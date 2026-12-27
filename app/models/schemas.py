from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, field_validator


# ==================== AUTH ====================

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=4, max_length=128)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=6, max_length=128)
    full_name: str = Field(..., min_length=1, max_length=100)
    email: Optional[str] = Field(default=None, max_length=120)


class GoogleLoginRequest(BaseModel):
    id_token: str = Field(..., min_length=20)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=4, max_length=128)
    new_password: str = Field(..., min_length=6, max_length=128)


class UserOut(BaseModel):
    id: str
    username: Optional[str] = None
    email: Optional[str] = None
    full_name: str
    avatar_url: Optional[str] = None
    role: Literal["admin", "parent"]
    auth_providers: List[str] = []
    is_active: bool = True
    has_family: bool = False
    family_id: Optional[str] = None
    managed_family_count: int = 0
    created_at: Optional[datetime] = None


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


# ==================== FAMILY ====================

class FamilyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    master_pin: str = Field(..., min_length=4, max_length=16)
    secret_hotkey: str = Field(default="Ctrl+Alt+Shift+U", min_length=3, max_length=50)
    member_user_ids: Optional[List[str]] = None

    @field_validator("master_pin")
    @classmethod
    def validate_pin(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 4:
            raise ValueError("Mã PIN phải có ít nhất 4 ký tự")
        return cleaned


class FamilyUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=100)
    master_pin: Optional[str] = Field(default=None, min_length=4, max_length=16)
    secret_hotkey: Optional[str] = Field(default=None, min_length=3, max_length=50)


class FamilyAssignMembersRequest(BaseModel):
    user_ids: List[str] = Field(default_factory=list)
    identifier: Optional[str] = Field(default=None, max_length=120)
    role: Literal["owner", "parent"] = "parent"


class FamilyMemberRoleUpdateRequest(BaseModel):
    role: Literal["owner", "parent"]


class VerifyPinRequest(BaseModel):
    pin: str = Field(..., min_length=1, max_length=16)


class FamilyMemberOut(BaseModel):
    user_id: str
    role: str
    username: Optional[str] = None
    email: Optional[str] = None
    full_name: Optional[str] = None
    avatar_url: Optional[str] = None
    system_role: Optional[str] = None


class FamilyOut(BaseModel):
    id: str
    name: str
    owner_id: str
    has_master_pin: bool
    secret_hotkey: str
    security_version: int
    device_count: int = 0
    members: List[FamilyMemberOut] = []
    created_at: Optional[datetime] = None


# ==================== DEVICE & POLICY ====================

SoftwareInstallPolicy = Literal["allow", "require_password", "block_all"]


class AllowedTimeWindow(BaseModel):
    start: str = Field(default="07:00", pattern=r"^\d{2}:\d{2}$")
    end: str = Field(default="21:30", pattern=r"^\d{2}:\d{2}$")


class DeviceControlsModel(BaseModel):
    monitoring_enabled: bool = True
    web_history_enabled: bool = True
    time_limit_enabled: bool = True
    force_lock_screen: bool = False
    network_blocked: bool = False
    software_install_policy: SoftwareInstallPolicy = "require_password"


class DeviceControlsUpdateRequest(BaseModel):
    monitoring_enabled: Optional[bool] = None
    web_history_enabled: Optional[bool] = None
    time_limit_enabled: Optional[bool] = None
    force_lock_screen: Optional[bool] = None
    network_blocked: Optional[bool] = None
    software_install_policy: Optional[SoftwareInstallPolicy] = None


TimeControlMode = Literal["schedule", "session"]


class TimePolicyModel(BaseModel):
    mode: TimeControlMode = "schedule"
    daily_limit_minutes: int = Field(default=120, ge=0, le=1440)
    weekday_limits: Optional[Dict[str, int]] = None  # optional keys: mon, tue, wed, thu, fri, sat, sun
    allowed_windows: List[AllowedTimeWindow] = Field(
        default_factory=lambda: [AllowedTimeWindow(start="07:00", end="21:30")]
    )
    warning_minutes_before: int = Field(default=5, ge=1, le=60)
    voice_warning_enabled: bool = True
    session_limit_minutes: int = Field(default=60, ge=1, le=1440)
    session_started_at: Optional[datetime] = None
    session_id: Optional[str] = None
    bonus_minutes_date: Optional[str] = None
    bonus_minutes_today: int = 0
    timezone_offset_minutes: int = 420  # UTC+7 default


class TimePolicyUpdateRequest(BaseModel):
    mode: Optional[TimeControlMode] = None
    daily_limit_minutes: Optional[int] = Field(default=None, ge=0, le=1440)
    weekday_limits: Optional[Dict[str, int]] = None
    allowed_windows: Optional[List[AllowedTimeWindow]] = None
    warning_minutes_before: Optional[int] = Field(default=None, ge=1, le=60)
    voice_warning_enabled: Optional[bool] = None
    session_limit_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    timezone_offset_minutes: Optional[int] = Field(default=None, ge=-720, le=840)


class StartSessionRequest(BaseModel):
    duration_minutes: int = Field(..., ge=1, le=1440)
    switch_to_session_mode: bool = True


class BonusTimeRequest(BaseModel):
    add_minutes: int = Field(..., ge=-720, le=720)
    reset: bool = False


class DeviceRenameRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)


class PairingCodeCreateRequest(BaseModel):
    expected_device_name: str = Field(..., min_length=1, max_length=100)


class PairingCodeOut(BaseModel):
    code: str
    expected_device_name: str
    expires_at: datetime
    used: bool = False
    device_id: Optional[str] = None


class ReportedStateOut(BaseModel):
    is_monitoring_active: bool = True
    is_screen_locked: bool = False
    lock_reason: Optional[str] = None
    is_network_blocked: bool = False
    active_seconds_today: int = 0
    active_seconds_mtd: int = 0
    applied_policy_version: int = 0
    current_user: Optional[str] = None


class DeviceOut(BaseModel):
    id: str
    family_id: str
    name: str
    hostname: str
    os_version: str
    agent_version: str
    is_online: bool
    last_seen_at: Optional[datetime] = None
    policy_version: int
    controls: DeviceControlsModel
    time_policy: TimePolicyModel
    reported_state: ReportedStateOut
    today_active_seconds: int = 0
    mtd_active_seconds: int = 0
    effective_daily_limit_minutes: int = 120
    created_at: Optional[datetime] = None


# ==================== AGENT ENDPOINTS ====================

class AgentPairRequest(BaseModel):
    pairing_code: str = Field(..., min_length=4, max_length=12)
    hostname: str = Field(..., min_length=1, max_length=128)
    os_version: str = Field(default="Windows", max_length=128)
    agent_version: str = Field(default="1.0.0", max_length=32)


class FamilySecuritySync(BaseModel):
    master_pin_hash: str
    secret_hotkey: str
    security_version: int


class AgentPairResponse(BaseModel):
    device_id: str
    device_token: str
    device_name: str
    family_id: str
    family_name: str
    policy_version: int
    controls: DeviceControlsModel
    time_policy: TimePolicyModel
    family_security: FamilySecuritySync


class AgentHeartbeatRequest(BaseModel):
    policy_version: int = 0
    force_sync: bool = False
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    active_seconds_today: int = Field(default=0, ge=0, le=86400)
    idle_seconds_today: int = Field(default=0, ge=0, le=86400)
    is_monitoring_active: bool = True
    is_screen_locked: bool = False
    lock_reason: Optional[str] = None
    is_network_blocked: bool = False
    current_user: Optional[str] = None
    agent_version: Optional[str] = None


class AgentHeartbeatResponse(BaseModel):
    changed: bool
    policy_version: int
    today_active_seconds: int
    mtd_active_seconds: int
    server_time: datetime
    controls: Optional[DeviceControlsModel] = None
    time_policy: Optional[TimePolicyModel] = None
    family_security: Optional[FamilySecuritySync] = None


class AgentLocalOverrideRequest(BaseModel):
    date: str = Field(..., pattern=r"^\d{4}-\d{2}-\d{2}$")
    set_monitoring_enabled: Optional[bool] = None
    unlock_force_lock: bool = False
    unblock_network: bool = False
    add_bonus_minutes: int = Field(default=0, ge=0, le=720)
    start_session_minutes: Optional[int] = Field(default=None, ge=1, le=1440)
    allow_install_temporarily: bool = False
    note: Optional[str] = None


class WebHistoryBatchItem(BaseModel):
    event_uid: Optional[str] = None
    visited_at: datetime
    browser: str = Field(..., max_length=32)
    url: str = Field(..., max_length=2048)
    domain: str = Field(..., max_length=255)
    title: Optional[str] = Field(default="", max_length=512)
    is_incognito_dns: bool = False


SoftwareEventType = Literal[
    "installed",
    "uninstalled",
    "install_blocked",
    "install_approved",
    "offline_unlock_success",
    "offline_unlock_failed",
    "uninstall_attempt_blocked",
]


class SoftwareEventBatchItem(BaseModel):
    event_uid: Optional[str] = None
    timestamp: datetime
    event_type: SoftwareEventType
    software_name: str = Field(..., max_length=255)
    version: Optional[str] = Field(default="", max_length=64)
    publisher: Optional[str] = Field(default="", max_length=255)
    installer_path: Optional[str] = Field(default="", max_length=1024)
    note: Optional[str] = Field(default="", max_length=512)


class AgentLogBatchRequest(BaseModel):
    web_histories: List[WebHistoryBatchItem] = Field(default_factory=list, max_length=500)
    software_events: List[SoftwareEventBatchItem] = Field(default_factory=list, max_length=200)


# ==================== ADMIN ====================

class AdminUserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=6, max_length=128)
    full_name: str = Field(..., min_length=1, max_length=100)
    email: Optional[str] = None
    role: Literal["admin", "parent"] = "parent"


class AdminUserUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    role: Optional[Literal["admin", "parent"]] = None
    is_active: Optional[bool] = None
    new_password: Optional[str] = Field(default=None, min_length=6, max_length=128)
