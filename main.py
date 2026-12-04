from fastapi import FastAPI, Depends, APIRouter, HTTPException
from utilities import get_db, get_httpx_session
from services.ip_scan_service import scan_ip_service
from services.domain_scan_service import scan_domain_service
from services.security_service import authenticate_user
from services.filehash_scan_service import scan_file_hash_service
from services.url_scan_service import scan_url_service
from services.admin_services.user_services import register_user, update_user_information
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from pyd_models import IPRequest,FileHashRequest,DomainRequest, URLRequest, CreateUseRequest, UpdateUserRequest
from administrative.logging import create_log
import httpx

api = FastAPI(
    title="Cybersecurity API",
    description="A cybersecurity IOC lookup API project made by 'Phewale Zembe'",
    version="1.0"
)

router = APIRouter(prefix="/api/v1")

@router.post("/scans/ipscans", tags=["scans", "IP"], summary="Allows users to conduct an IOC lookup on an IP address")
async def scan_ip(request: IPRequest,db:AsyncSession = Depends(get_db), httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None
    
    results = await scan_ip_service(scan_engines=request.scan_engines, target=request.target_ip, httpxclient=httpxclient)

    create_log(log_type="scan_result", log_detail="standard_scan", subject_name=username, subject_id=user_id, db=db,scan_result=results)

    return {"results": results}


@router.post("/scans/filescans/hash", tags=["scans", "file"], summary="Allows users to conduct an IOC lookup on a file hash")
async def scan_file_hash(request: FileHashRequest,db: AsyncSession = Depends(get_db), httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None
    
    results = scan_file_hash_service(scan_engines=request.scan_engines, target=request.target_hash, httpxclient=httpxclient)
    create_log(log_type="scan_result", log_detail="standard_scan", subject_name=username, subject_id=user_id, db=db, scan_result=results)
    
    return {"results": results}

@router.post("/scans/urlscans", tags=["scans", "url"], summary="Allows users to conduct an IOC lookup on a URL")
async def scan_url(request: URLRequest, db:Session = Depends(get_db), httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    
    username = user_credentials.get("username")
    user_id = user_credentials.get("user_id")

    assert user_id is not None
    assert username is not None

    results = await scan_url_service(scan_engines=request.scan_engines, target=request.target_url, httpxclient=httpxclient)
    
    create_log(log_type="scan_result", log_detail="standard_scan", subject_name=username, subject_id=user_id, db=db, scan_result=results)

    return {"results": results}

@router.post("/scans/domainscans", tags=["scans", "domain"], summary="Allows users to conduct an IOC lookup on a domain")
async def scan_domain(request: DomainRequest,db: AsyncSession = Depends(get_db), httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None

    results = await scan_domain_service(scan_engines=request.scan_engines, target=request.target_domain, httpxclient=httpxclient)

    create_log(log_type="scan_result", log_detail="standard_scan", subject_name=username, subject_id=user_id, db=db, scan_result=results)

    return {"results": results}

@router.post("/admin/users", tags=["administrative", "user_management"], summary="Allows an admin user to create a new user")
async def create_user(request: CreateUseRequest, db: AsyncSession = Depends(get_db), user_credentials: dict = Depends(authenticate_user)):

    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    is_admin: bool = user_credentials.get("is_admin", False)

    if not is_admin:
        raise HTTPException(
            status_code=401,
            detail="You are not authorized to do this"
        )

    assert user_id is not None
    assert username is not None

    await register_user(db=db, user=request)

    create_log(log_type="administrative", log_detail="new_user", subject_name=username, subject_id=user_id, db=db, scan_result={"new_user": request.username})

    return {"Confirmation": "The user was successfully registered"}

@router.patch("/admin/users", tags=["administrative", "user_management"], summary="Allows an admin user to update their own credentials or another user's credentials")
async def update_credentials(request: UpdateUserRequest, db: AsyncSession = Depends(get_db), user_credentials: dict = Depends(authenticate_user)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    is_admin: bool = user_credentials.get("is_admin", False)

    if not is_admin:
            raise HTTPException(
                status_code=401,
                detail="You are not authorized to do this"
            )

    assert user_id is not None
    assert username is not None

    results = await update_user_information(db=db, credential=request, user_id=user_id)

    create_log(log_detail="")
    return {"results": results}

@router.delete("/admin/users/{target_username}", tags=["administrative", "user_management"], summary="Allows an admin user to delete a user"):
async def delete_user(target_username:str,user_credentials: dict = Depends(authenticate_user)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    is_admin: bool = user_credentials.get("is_admin", False)
    
    if not is_admin:
            raise HTTPException(
                status_code=401,
                detail="You are not authorized to do this"
            )

    #NOTE: continue from here