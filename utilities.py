from typing import Any, Literal
import httpx
import bcrypt
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine, AsyncSession
from administrative.logging import LogDetail, create_log
from fastapi import UploadFile, BackgroundTasks
from exc_helper.exc_helpers import empty_file_exc, large_file_exc, unnamed_file_exc
from functools import lru_cache
from config import settings
import secrets
import json
@lru_cache
def get_config_settings():
    return settings

config_settings = get_config_settings()
DATABASE_URL = (
    f"postgresql+psycopg://{config_settings.POSTGRES_USER}:"
    f"{config_settings.POSTGRES_PASS}@{config_settings.POSTGRES_HOSTNAME}:5432/"
    f"{config_settings.DATABASE_NAME}"
)

engine = create_async_engine(DATABASE_URL, echo=False)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    autoflush=False,
    expire_on_commit=False,
)

async def get_db():
    async with AsyncSessionLocal() as db:
        yield db

async def _write_log_in_background(log_type: Literal["administrative", "scan_result"],log_detail: LogDetail,subject_name: str,subject_id: str,scan_result: dict[str, Any] | None = None,admin_data: str = "") -> None:
    async with AsyncSessionLocal() as db:
        await create_log(
            log_type=log_type,
            log_detail=log_detail,
            subject_name=subject_name,
            subject_id=subject_id,
            db=db,
            scan_result=scan_result,
            admin_data=admin_data,
        )

def scan_response_template(result: tuple[bool, str|dict[str, str]], service: Literal["Ipinfo", "Alienvault", "Virustotal", "AbuselPDB"], scan_type:Literal["IPaddress", "Domain", "URL", "File"]):
    if result[0] is True:
        response = {
            "Result":
            {
                "service": service,
                "scan_type": scan_type,
                "Status": "Successful",
                "Data":result[1]
            }
        }
    else:
        response ={
            "Result":
            {
                "service": service,
                "scan_type": scan_type,
                "Status": "Failed",
                "Reason": result[1]
            }
        }

    return response

async def get_httpx_session():
    async with httpx.AsyncClient() as client:
        yield client

def validate_file(file: UploadFile):
    file_size = file.size or 0
    if not file_size:
        empty_file_exc()
    
    if file_size > 32*1024*1024:
        large_file_exc()

    if not file.filename:
        unnamed_file_exc()
    

def get_background_task_manager():
    background_task_manager = BackgroundTasks()
    return background_task_manager

def generate_api_key():
    key = secrets.token_urlsafe(32)
    return key


def parse_json_response(response: httpx.Response) -> tuple[bool, dict[str, Any] | str]:
    try:
        payload = response.json()
    except ValueError:
        return False, "The API server returned invalid JSON."

    if not isinstance(payload, dict):
        return False, "The API server returned an unexpected JSON structure."

    return True, payload
