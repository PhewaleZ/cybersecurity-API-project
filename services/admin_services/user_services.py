from pyd_models import CreateUserRequest, UpdateUserRequest
from sqlalchemy.ext.asyncio import AsyncSession
from database.db_functions import create_user, delete_user, update_user_username, update_user_key, update_user_email, retrieve_user_by_id, retrieve_user_by_username, retrieve_admin_users, retrieve_all_users, retrieve_users
from utilities import generate_api_key, AsyncSessionLocal
from exc_helper.exc_helpers import duplicate_found_exc, internal_database_exc, missing_resource_exc, invalid_uuid_exc
import asyncio
from uuid import UUID
from datetime import datetime
from typing import Literal
import hashlib
import uuid
from database.db_schema import User
async def register_user(db: AsyncSession, user: CreateUserRequest):
    key = generate_api_key()
    hashed_key = hashlib.sha256(key.encode()).hexdigest()
    result = await create_user(db=db, username=user.username, hashed_key=hashed_key, email = user.email, role=user.role)
    if not result[0] and result[1] == "Duplicate Values" :
        duplicate_found_exc()
    
    if not result[0] and result[1] != "Duplicate Values":
        internal_database_exc()

    return key

async def find_user(db: AsyncSession, target_user: str):
    user: False | None | User = False # pyright: ignore[reportGeneralTypeIssues] Temporary fix
    search_by: Literal["UUID", "USERNAME"] = "UUID"
    try:
        u = uuid.UUID(str(target_user))

        if u.version != 7:
            invalid_uuid_exc()

        target_user = target_user.lower()
    except:
        search_by = "USERNAME"

    if search_by =="UUID":
        user = await retrieve_user_by_id(db=db, user_id=target_user)

        if user is False:
            internal_database_exc()

    if search_by == "USERNAME":
        user = await retrieve_user_by_username(db=db, username=target_user)

        if user is False:
            internal_database_exc()

    if user is None:
        missing_resource_exc()

    return {
        "ID": user.id,
        "Name": user.username,
        "Role": user.role,
        "Email": user.email,
        "Creation Date": user.creation_date
    }

async def query_users(db: AsyncSession,
    name: str | None = None,
    email: str | None = None,
    user_id: UUID | None = None,
    created_after: datetime | None = None,
    created_before: datetime | None = None,
    order: Literal["asc", "desc", "dsc"] | None = None,
    limit: int | None = 30,
    offset: int | None = None) -> list[dict[str,str]]:

    users = []
    results = await retrieve_users(db=db, name=name, email=email, user_id=user_id, created_after=created_after, created_before=created_before, order=order, limit=limit, offset=offset)
    if results is False:
        internal_database_exc()

    for user in results:
        users.append({"Name":user.get("username"),
                      "ID": user.get("id"),
                      "Email":user.get("email"),
                      "Role": user.get("role"),
                      "Creation Date": user.get("creation_date")})

    return users

async def update_user_information(db: AsyncSession, credentials: UpdateUserRequest, user_id: str) -> list[dict[str, str]]:
    tasks = []

    user = await retrieve_user_by_id(db=db, user_id=credentials.target_user_id)

    if user is False:
        internal_database_exc()
    if user is None:
        missing_resource_exc()

    for cred_key, cred_value in credentials.credentials.items():
        tasks.append(update_credential_field(credential=cred_key, new_value=cred_value, user_id=user_id))

    results = asyncio.gather(*tasks)

    return await results

async def update_credential_field(credential: str, new_value: str, user_id: str) -> dict:
    match credential:
        case "username":
            async with AsyncSessionLocal() as db:
                results = await update_user_username(db=db, user_id=user_id, new_username=new_value)
            if results:
                return {"Username result" : "Successfully changed"}
            else:
                return {"Username result": "Username change failed"}
        case "key":
            new_key = generate_api_key()
            key = hashlib.sha256(new_key.encode()).hexdigest()
            async with AsyncSessionLocal() as db:
                results = await update_user_key(db=db, user_id=user_id, new_key=key)
            if results:
                return {"Key result": f"Your new key is (Discard after seeing) : {new_key}"}
            else:
                return {"Key result": "Key change failed "}
        case "email":
            async with AsyncSessionLocal() as db:
                results = await update_user_email(db=db, user_id=user_id, new_email=new_value)
            if results:
                return {"Email result": "Successfully changed"}
            else:
                return {"Email result": "Email change failed"}
        case _:
            return {}

async def remove_user(db: AsyncSession, target_username: str) -> None:   

    results = await delete_user(db=db, target_username=target_username)
    if results is None:
        missing_resource_exc()

    if results is False:
        internal_database_exc()

async def list_administrators(db: AsyncSession):
    administrators = []
    results = await retrieve_admin_users(db=db)

    if results is False:
        internal_database_exc()

    for result in results:
        administrators.append({"Name": result.get("username"),
                               "ID": result.get("id"),
                               "Email": result.get("email"),
                               "Creation Date": result.get("creation_date")}
                               )

    return administrators