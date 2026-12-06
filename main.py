from fastapi import FastAPI, Depends, APIRouter, BackgroundTasks, HTTPException, UploadFile
from utilities import _write_log_in_background, get_db, get_httpx_session, validate_file
from services.ip_scan_service import scan_ip_service
from services.domain_scan_service import scan_domain_service
from services.security_service import authenticate_user
from services.file_scan_service import scan_file_hash_service, scan_file_service
from services.url_scan_service import scan_url_service
from services.admin_services.user_services import register_user, remove_user, update_user_information, list_administrators, list_all_users, query_user
from services.admin_services.logging_services import list_all_logs, list_user_logs
from sqlalchemy.ext.asyncio import AsyncSession
from pyd_models import IPRequest,FileHashRequest,DomainRequest, URLRequest, CreateUseRequest, UpdateUserRequest, FileRequest, UserRole
from rate_limiting import rate_limit
import httpx
api = FastAPI(
    title="Cybersecurity API",
    description="A cybersecurity IOC lookup API developed by 'Phewale Zembe'",
    version="2.0"
)

router = APIRouter(
    prefix="/api/v1",
    dependencies=[Depends(rate_limit)],
)

@router.post("/scans/ipscans", tags=["scans", "IP"], summary="Allows users to conduct an IOC lookup on an IP address")
async def scan_ip(request: IPRequest, background_tasks: BackgroundTasks, httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None
    
    results = await scan_ip_service(scan_engines=request.scan_engines, target=request.target_ip, httpxclient=httpxclient)

    for result in results:
        background_tasks.add_task(
            _write_log_in_background,
            log_type="scan_result",
            log_detail="standard_scan",
            subject_name=username,
            subject_id=user_id,
            scan_result=result,
        )
        
    return {"results": results}


@router.post("/scans/filescans/hash", tags=["scans", "file"], summary="Allows users to conduct an IOC lookup on a file hash")
async def scan_file_hash(request: FileHashRequest, background_tasks: BackgroundTasks, httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):

    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None
    
    results = await scan_file_hash_service(scan_engines=request.scan_engines, target=request.target_hash, httpxclient=httpxclient)

    for result in results:
        background_tasks.add_task(_write_log_in_background,
            log_type="scan_result",
            log_detail="standard_scan",
            subject_name=username,
            subject_id=user_id,
            scan_result=result
        )
    
    return {"results": results}

#NOTE: IMPLEMENT STRICTER RATE LIMITING FOR THIS ENDPOINT
@router.post("/scans/filescans/files", tags=["scans", "file"], summary="Allows users to upload a file and have it sent to external API's ")
async def scan_file(file: UploadFile, request:FileRequest, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db), user_credentials: dict = Depends(authenticate_user), httpxclient: httpx.AsyncClient = Depends(get_httpx_session)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None

    #Files greater than 32MB are rejected
    validate_file(file=file)

    results = await scan_file_service(scan_engines=request.scan_engines, file=file, httpxclient=httpxclient)

    for result in results:
        background_tasks.add_task(_write_log_in_background,
            log_type="scan_result",
            log_detail="standard_scan",
            subject_name=username,
            subject_id=user_id,
            scan_result=result
        )

    return {"results": results}
    

@router.post("/scans/urlscans", tags=["scans", "url"], summary="Allows users to conduct an IOC lookup on a URL")
async def scan_url(request: URLRequest, background_tasks: BackgroundTasks, httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    username = user_credentials.get("username")
    user_id = user_credentials.get("user_id")

    assert user_id is not None
    assert username is not None

    results = await scan_url_service(scan_engines=request.scan_engines, target=request.target_url, httpxclient=httpxclient)
    for result in results:
        background_tasks.add_task(
            _write_log_in_background,
            log_type="scan_result",
            log_detail="standard_scan",
            subject_name=username,
            subject_id=user_id,
            scan_result=result
        )
        
    return {"results": results}

@router.post("/scans/domainscans", tags=["scans", "domain"], summary="Allows users to conduct an IOC lookup on a domain")
async def scan_domain(request: DomainRequest, background_tasks: BackgroundTasks, httpxclient: httpx.AsyncClient = Depends(get_httpx_session), user_credentials: dict = Depends(authenticate_user)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")

    assert user_id is not None
    assert username is not None

    results = await scan_domain_service(scan_engines=request.scan_engines, target=request.target_domain, httpxclient=httpxclient)
    for result in results:
        background_tasks.add_task(
            _write_log_in_background,
            log_type="scan_result",
            log_detail="standard_scan",
            subject_name=username,
            subject_id=user_id,
            scan_result=result
        )
        
    return {"results": results}


@router.post("/admin/users", tags=["administrative", "user management"], summary="Allows an admin user to create a new user")
async def create_user(request: CreateUseRequest, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db), user_credentials: dict = Depends(authenticate_user)):

    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    role: UserRole | None = user_credentials.get("role")

    if role != UserRole.ADMIN:
        raise HTTPException(
            status_code=403,
            detail="You are not authorized to do this"
        )

    assert user_id is not None
    assert username is not None

    await register_user(db=db, user=request)

    #For the creation of a user, the username, not an id is used
    background_tasks.add_task(
        _write_log_in_background,
        log_type="administrative",
        log_detail="new_user",
        subject_name=username,
        subject_id=user_id,
        admin_data=request.username
    )

    return {"Confirmation": "The user was successfully registered"}

@router.patch("/admin/users", tags=["administrative", "user management"], summary="Allows an admin user to update their own credentials or another user's credentials")
async def update_credentials(request: UpdateUserRequest, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db), user_credentials: dict = Depends(authenticate_user)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    role: UserRole | None = user_credentials.get("role")

    if role != UserRole.ADMIN:
            raise HTTPException(
                status_code=403,
                detail="You are not authorized to do this"
            )

    assert user_id is not None
    assert username is not None

    results = await update_user_information(db=db, credential=request, user_id=request.target_user_id)


    background_tasks.add_task(
        _write_log_in_background,
        log_type="administrative",
        log_detail="user_update",
        subject_name=username,
        subject_id=user_id,
        admin_data=request.target_user_id
    )
    
    return {"results": results}

@router.delete("/admin/users/{target_username}", tags=["administrative", "user management"], summary="Allows an admin user to delete a user")
async def delete_user(target_username: str, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db), user_credentials: dict = Depends(authenticate_user)):
    
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    role: UserRole | None = user_credentials.get("role")

    if role != UserRole.ADMIN:
        raise HTTPException(
            status_code=403,
            detail="You are not authorized to do this",
        )

    assert user_id is not None
    assert username is not None

    await remove_user(db=db, target_username=target_username)
    background_tasks.add_task(
        _write_log_in_background,
        log_type="administrative",
        log_detail="deleted_user",
        subject_name=username,
        subject_id=user_id,
        admin_data=target_username
    )

    return {"Confirmation": "The user was successfully deleted"}

#user can be an ID or username
@router.get("/admin/users/{target_user}", tags=["administrative", "user management"], summary="Allows an admin to retrieve a users information")
async def view_user(target_user:str, user_credentials: dict = Depends(authenticate_user), db: AsyncSession = Depends(get_db)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    role: UserRole | None = user_credentials.get("role")
    if role != UserRole.ADMIN:
        raise HTTPException(
            status_code=403,
            detail="You are not authorized to do this",
        )
    
    assert user_id is not None
    assert username is not None

    results = await query_user(db=db, target_user=target_user)
    return {"User": results}
    

@router.get("/admin", tags = ["administrative"], summary="Retrieves all users with administrative privileges")
async def view_all_administrators(user_credentials: dict = Depends(authenticate_user), db: AsyncSession = Depends(get_db)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    role: UserRole | None = user_credentials.get("role")
    if role != UserRole.ADMIN:
        raise HTTPException(
            status_code=403,
            detail="You are not authorized to do this",
        )
    
    assert user_id is not None
    assert username is not None

    results = await list_administrators(db=db)

    return {"Administrators": results}

@router.get("/admin/users", tags = ["administrative"], summary="Retrieves all users")
async def view_all_users(user_credentials: dict = Depends(authenticate_user), db: AsyncSession = Depends(get_db)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    role: UserRole | None = user_credentials.get("role")
    if role != UserRole.ADMIN:
        raise HTTPException(
            status_code=403,
            detail="You are not authorized to do this",
        )
    
    assert user_id is not None
    assert username is not None

    results = await list_all_users(db=db)

    return {"Users": results}

@router.get("/admin/logs", tags=["administrative", "logging"], summary="Retrieves all logs from the database")
async def view_all_logs(user_credentials: dict = Depends(authenticate_user), db: AsyncSession = Depends(get_db)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    role: UserRole | None = user_credentials.get("role")
    if role != UserRole.ADMIN:
        raise HTTPException(
            status_code=403,
            detail="You are not authorized to do this",
        )
    
    assert user_id is not None
    assert username is not None

    logs = await list_all_logs(db=db)

    return {"Logs": logs}

@router.get("/admin/logs/{target_username}",tags=["administrative", "logging"], summary="Retrieves logs from a the user specified in the URL from the database")
async def view_user_logs(target_username:str, user_credentials: dict = Depends(authenticate_user), db: AsyncSession = Depends(get_db)):
    user_id = user_credentials.get("user_id")
    username = user_credentials.get("username")
    role: UserRole | None = user_credentials.get("role")
    if role != UserRole.ADMIN:
        raise HTTPException(
            status_code=403,
            detail="You are not authorized to do this",
        )
    
    assert user_id is not None
    assert username is not None

    logs = await list_user_logs(db=db, target_username=target_username)

    return {"Logs": logs}


api.include_router(router)
