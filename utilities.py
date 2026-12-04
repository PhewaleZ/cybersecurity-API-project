from typing import Literal
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from dotenv import load_dotenv
from os import getenv
import bcrypt

load_dotenv()
POSTGRES_PASS = getenv("POSTGRES_PASS")
DATABASE_NAME = getenv("DATABASE_NAME")
POSTGRES_USER =  getenv("POSTGRES_USER")
POSTGRES_HOSTNAME = getenv("POSTGRES_HOSTNAME")
DATABASE_URL = f"postgresql+psycopg://{POSTGRES_USER}:{POSTGRES_PASS}@{POSTGRES_HOSTNAME}:5432/{DATABASE_NAME}"


engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False
)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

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