from fastapi import FastAPI, Depends,HTTPException
from utilities import get_db, get_httpx_session
from services.ip_scan_service import scan_ip_service
from services.domain_scan_service import scan_domain_service
from services.security_service import authenticate_user
from services.filehash_scan_service import scan_file_hash_service
from services.url_scan_service import scan_url_service
from sqlalchemy.ext.asyncio import AsyncSession
from ipaddress import IPv4Address, IPv6Address
from sqlalchemy.orm import Session
from typing import Literal
from pyd_models import IPRequest,FileHashRequest,DomainRequest, URLRequest
from administrative.logging import create_log
import httpx

api = FastAPI(
    title="Cybersecurity API",
    description="A cybersecurity IOC lookup API project made by 'Phewale Zembe'",
    version="1.0"
)

@api.post("/scans/ipscans")
async def scan_ip(request: IPRequest,db:AsyncSession = Depends(get_db), httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None
    
    results = await scan_ip_service(scan_engines=request.scan_engines, target=request.target_ip, httpxclient=httpxclient)

    create_log(log_type="scan_result", log_detail="standard_scan", subject_name=username, subject_id=user_id, db=db,scan_result=results)

    return {"results": results}


@api.post("/scans/filescans/hash")
async def scan_file_hash(request: FileHashRequest,db: AsyncSession = Depends(get_db), httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None
    
    results = scan_file_hash_service(scan_engines=request.scan_engines, target=request.target_hash, httpxclient=httpxclient)
    create_log(log_type="scan_result", log_detail="standard_scan", subject_name=username, subject_id=user_id, db=db, scan_result=results)
    
    return {"results": results}

@api.post("/scans/urlscans")
async def scan_url(request: URLRequest, db:Session = Depends(get_db), httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    
    username = user_credentials.get("username")
    user_id = user_credentials.get("user_id")

    assert user_id is not None
    assert username is not None

    results = await scan_url_service(scan_engines=request.scan_engines, target=request.target_url, httpxclient=httpxclient)
    
    create_log(log_type="scan_result", log_detail="standard_scan", subject_name=username, subject_id=user_id, db=db, scan_result=results)

    return {"results": results}

@api.post("/scans/domainscans")
async def scan_domain(request: DomainRequest,db: AsyncSession = Depends(get_db), httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None

    results = await scan_domain_service(scan_engines=request.scan_engines, target=request.target_domain, httpxclient=httpxclient)

    create_log(log_type="scan_result", log_detail="standard_scan", subject_name=username, subject_id=user_id, db=db, scan_result=results)

    return {"results": results}
            



                
                    


    
