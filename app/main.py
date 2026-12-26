from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import admin, agent, auth, devices, families
from app.core.config import get_settings
from app.core.database import get_db

settings = get_settings()

app = FastAPI(
    title="TLA Monitor Agent Control Service",
    description="Serverless Backend API for Parental PC Monitoring & Control (FastAPI + MongoDB Atlas)",
    version="1.0.0",
)

origins = settings.cors_origin_list
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=origins != ["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
async def root():
    return {
        "service": "tla-agent-control-service",
        "version": "1.0.0",
        "status": "running",
        "docs": "/docs",
    }


@app.get("/api/health")
async def health_check(db=Depends(get_db)):
    await db.command("ping")
    return {
        "ok": True,
        "database": settings.DB_NAME,
        "google_auth_enabled": bool(settings.GOOGLE_CLIENT_ID),
    }


app.include_router(auth.router, prefix="/api/v1")
app.include_router(families.router, prefix="/api/v1")
app.include_router(devices.router, prefix="/api/v1")
app.include_router(agent.router, prefix="/api/v1")
app.include_router(admin.router, prefix="/api/v1")
