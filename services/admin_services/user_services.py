from pyd_models import CreateUserRequest, UpdateUserRequest, UserRole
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

async def register_user(db: AsyncSession, user: CreateUserRequest) -> str:
    key = generate_api_key()
    hashed_key = hashlib.sha256(key.encode()).hexdigest()
    result = await create_user(db=db, username=user.username, hashed_key=hashed_key, email = user.email, role=user.role)
    if not result[0] and result[1] == "DUPLICATE_ERROR" :
        duplicate_found_exc()
    
    if not result[0] and result[1] == "DATABASE_ERROR":
        internal_database_exc()

    return key

async def find_user(db: AsyncSession, target_user: str) -> dict:
    
    #To prevent "Possibly Unbound Error"
    user = ""
    
    search_by: Literal["UUID", "USERNAME"] = "UUID"

    #This section evaluates if the provided parameter is a uuid
    try:
        u = uuid.UUID(str(target_user))

        if u.version != 7:
            invalid_uuid_exc()

        target_user = target_user.lower()
    except:
        search_by = "USERNAME"

    if search_by =="UUID":
        user = await retrieve_user_by_id(db=db, user_id=target_user)

        if not user[0]:
            if user[1] == "DATABASE_ERROR":
                internal_database_exc()

            if user[1] == "NOT_FOUND_ERROR":
                missing_resource_exc()

    if search_by == "USERNAME":
        user = await retrieve_user_by_username(db=db, username=target_user)

        if not user[0]:
            if user[1] == "DATABASE_ERROR":
                internal_database_exc()

            if user[1] == "NOT_FOUND_ERROR":
                missing_resource_exc()

    assert isinstance(user[1], User)
    
    return {
        "ID": user[1].id,
        "Name": user[1].username,
        "Role": user[1].role,
        "Email": user[1].email,
        "Creation Date": user[1].creation_date
    }

async def query_users(db: AsyncSession,
    name: str | None = None,
    email: str | None = None,
    user_id: UUID | None = None,
    created_after: datetime | None = None,
    created_before: datetime | None = None,
    order: Literal["asc", "desc", "dsc"] | None = None,
    limit: int | None = 30,
    offset: int | None = None) -> list[dict]:

    users = []
    results = await retrieve_users(db=db, name=name, email=email, user_id=user_id, created_after=created_after, created_before=created_before, order=order, limit=limit, offset=offset)
    if not results[0]:
        internal_database_exc()

    for user in results[1]:
        assert isinstance(user, dict)
        users.append({"Name":user.get("username"),
                      "ID": user.get("id"),
                      "Email":user.get("email"),
                      "Role": user.get("role"),
                      "Creation Date": user.get("creation_date")})

    return users

async def update_user_information(db: AsyncSession, credentials: UpdateUserRequest, user_id: str) -> list[dict[str, str]]:
    tasks = []

    user = await retrieve_user_by_id(db=db, user_id=credentials.target_user_id)

    if not user[0]:
        if user[1] == "NOT_FOUND_ERROR":
            missing_resource_exc()

        if user[1] == "DATABASE_ERROR":
            internal_database_exc()

    for cred_key, cred_value in credentials.credentials.items():
        tasks.append(update_credential_field(credential=cred_key, new_value=cred_value, user_id=user_id))

    results = asyncio.gather(*tasks)

    return await results

async def update_credential_field(credential: str, new_value: str, user_id: str) -> dict:
    match credential:
        case "username":
            async with AsyncSessionLocal() as db:
                results = await update_user_username(db=db, user_id=user_id, new_username=new_value)
            if results[0]:
                return {"Username result" : "Successfully changed"}
            else:
                if results[1] == "DATABASE_ERROR":
                    return {"Username result": "Username change failed, an internal database error has occured"}
                elif results[1] == "DUPLICATE_ERROR":
                    return {"Username result": "Username change failed, The provided username is already in use"}
                else:
                    return {}
        case "key":
            new_key = generate_api_key()
            key = hashlib.sha256(new_key.encode()).hexdigest()
            async with AsyncSessionLocal() as db:
                results = await update_user_key(db=db, user_id=user_id, new_key=key)
            if results[0]:
                return {"Key result": f"Your new key is (Discard after seeing) : {new_key}"}
            else:
                if results[1] == "DATABASE_ERROR":
                    return {"Key result": "key change failed, an internal database error has occured"}
                else:
                    return {}
        case "email":
            async with AsyncSessionLocal() as db:
                results = await update_user_email(db=db, user_id=user_id, new_email=new_value)
            if results[0]:
                return {"Email result": "Successfully changed"}
            else:
                if results[1] == "DATABASE_ERROR":
                    return {"Email result": "Email change failed, an internal database error has occured"}
                elif results[1] == "DUPLICATE_ERROR":
                    return {"Email result": "Email change failed, The provided Email is already in use"}
                else:
                    return {}
        case _:
            return {}

async def remove_user(db: AsyncSession, target_username: str) -> None:   

    results = await delete_user(db=db, target_username=target_username)
    if not results[0]:
        if results[1] == "NOT_FOUND_ERROR":
            missing_resource_exc()

        if results[1] == "DATABASE_ERROR":
            internal_database_exc()

async def list_administrators(db: AsyncSession) -> list[dict]:
    administrators = []
    results = await retrieve_admin_users(db=db)

    if not results[0]:
        internal_database_exc()

    for result in results[1]:
        assert isinstance(result, dict)
        administrators.append({"Name": result.get("username"),
                               "ID": result.get("id"),
                               "Email": result.get("email"),
                               "Role": result.get("role"),
                               "Creation Date": result.get("creation_date")}
                               )

    return administrators