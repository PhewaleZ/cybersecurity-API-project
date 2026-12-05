from typing import Any, Literal
import httpx
from os import getenv
import bcrypt
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine, AsyncSession
from dotenv import load_dotenv
from administrative.logging import LogDetail, create_log
from fastapi import UploadFile, HTTPException

load_dotenv()
POSTGRES_PASS = getenv("POSTGRES_PASS")
DATABASE_NAME = getenv("DATABASE_NAME")
POSTGRES_USER =  getenv("POSTGRES_USER")
POSTGRES_HOSTNAME = getenv("POSTGRES_HOSTNAME")
DATABASE_URL = f"postgresql+psycopg://{POSTGRES_USER}:{POSTGRES_PASS}@{POSTGRES_HOSTNAME}:5432/{DATABASE_NAME}"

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

def hash_password(plaintxt_password: str):
    hashed_password = bcrypt.hashpw(password=plaintxt_password.encode(), salt=bcrypt.gensalt())
    return hashed_password.decode()

def validate_file(file: UploadFile):
    file_size= file.size
    if not file_size:
        raise HTTPException(
            status_code=422,
            detail="The file provided is empty"
        )
    
    if file_size > 32*1024*1024:
        raise HTTPException(
            status_code=422,
            detail="The file size provided is over 32MB"
        )

    if not file.filename:
        raise HTTPException(
            status_code=422,
            detail="The file has no name"
        )
    
