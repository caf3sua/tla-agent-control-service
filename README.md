# TLA Agent Control Service (FastAPI Serverless + MongoDB Atlas)

Backend điều khiển và lưu trữ trung tâm cho hệ thống giám sát máy tính trẻ em, thiết kế tương thích 100% với **Vercel Python Serverless** và **MongoDB Atlas**.

## Tính năng chính
- **Xác thực kép**:
  - Đăng nhập tài khoản **Admin / Local** (`username` + `password`, tự động seed tài khoản Admin mặc định lần đầu).
  - **Social Login qua Google** (`POST /api/v1/auth/google` — xác thực stateless `id_token`).
- **Quản lý Gia đình & Thiết bị**:
  - Mã PIN Phụ huynh băm chuẩn **PBKDF2-HMAC-SHA256** để đồng bộ và xác thực offline dưới Windows Agent (.NET 8).
  - Sinh mã ghép nối PC 6 ký tự (`pairing_codes`, tự hết hạn sau 15 phút bằng MongoDB TTL Index).
- **Smart Heartbeat 4 giây (Delta Sync)**:
  - Chỉ truyền cấu hình mới khi `policy_version` thay đổi.
  - Tổng hợp tức thì thời gian dùng **Hôm nay** và **Từ đầu tháng đến nay (MTD)**.
- **Lưu trữ Log theo lô**: Lịch sử duyệt web (bao gồm DNS ẩn danh) & sự kiện cài/gỡ/chặn phần mềm, mở khóa offline.

## Chạy Local Development
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
Tài liệu Swagger UI: `http://localhost:8000/docs`

## Deploy lên Vercel
1. Import repository `tla-agent-control-service` vào Vercel.
2. Khai báo các Environment Variables trên Vercel Dashboard (xem `.env.example`):
   - `MONGODB_URI`
   - `DB_NAME` (`agent_monitor`)
   - `JWT_SECRET_KEY`
   - `ADMIN_USERNAME` / `ADMIN_PASSWORD`
   - `GOOGLE_CLIENT_ID` *(tùy chọn, dùng cho Google Login)*
   - `CORS_ORIGINS` *(URL Vercel của `tla-agent-control-web` hoặc `*`)*
3. Bấm **Deploy** (`vercel.json` và `api/index.py` đã cấu hình sẵn).
