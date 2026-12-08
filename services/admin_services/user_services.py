from pyd_models import CreateUseRequest, UpdateUserRequest
from sqlalchemy.ext.asyncio import AsyncSession
from database.db_functions import add_user, delete_user, update_user_username, update_user_key, update_user_email, retrieve_user_by_id, retrieve_user_by_username, retrieve_admin_users, retrieve_all_users, retrieve_users
from utilities import hash_password
from fastapi import HTTPException
import asyncio
from uuid6 import UUID
from datetime import datetime
from typing import Literal

async def register_user(db: AsyncSession, user: CreateUseRequest) -> None:
    key = hash_password(plaintxt_password=user.key)
    result = await add_user(db=db, username=user.username, hashed_key=key, email = user.email, role=user.role)
    if not result[0] and result[1] == "Duplicate Values" :
        raise HTTPException(
            status_code=422,
            detail="Verify the email and/or username, for duplicate values"
        )
    
    if not result[0] and result[1] != "Duplicate Values":
        raise HTTPException(
            status_code=500,
            detail="An internal database error has occured"
        )

    if result[0]:
        return

#This function searches for a specific user using an already known username. First the specific user is searched assuming that the parameter is their username, then if no result is found, the user is searched assuming the parameter is an ID
async def find_user(db: AsyncSession, target_user: str):
    user = await retrieve_user_by_id(db=db, user_id=target_user)

    if user is False:
        raise HTTPException(
            status_code=500,
            detail="An internal database error has occured"
        )
    
    if user is None:
        user = await retrieve_user_by_username(db=db, username=target_user)

    if user is False:
        raise HTTPException(
                    status_code=500,
                    detail="An internal database error has occured"
                )

    if user is None:
        raise HTTPException(
            status_code=404,
            detail="The specified user doesn't exist"
        )

    return {
        "ID": user.id,
        "Username": user.username,
        "Role": user.role,
        "Email": user.email
    }

async def query_users(db: AsyncSession,
    name: str | None = None,
    email: str | None = None,
    user_id: UUID | None = None,
    created_after: datetime | None = None,
    created_before: datetime | None = None,
    order: Literal["asc", "dsc"] | None = None,
    limit: int | None = 30,
    offset: int | None = None) -> list[dict[str,str]]:

    users = []
    results = await retrieve_users(db=db, name=name, email=email, user_id=user_id, created_after=created_after, created_before=created_before, order=order, limit=limit, offset=offset)
    if results is False:
        raise HTTPException(
            status_code=500,
            detail="An internal database error has occured"
        )

    for user in results:
        users.append({"Name":user.get("username"),
                      "ID": user.get("id"),
                      "Email":user.get("email"),
                      "Role": user.get("role"),
                      "Creation Date": user.get("creation_date")})

    return users
async def update_user_information(db: AsyncSession, credential: UpdateUserRequest, user_id: str) -> list[dict[str, str]]:
    tasks = []

    user = await retrieve_user_by_id(db=db, user_id=credential.target_user_id)

    if user is False:
        raise HTTPException(
            status_code=500,
            detail="An internal database error has occured"
        )
    if user is None:
        raise HTTPException(
            status_code=404,
            detail="The user does not exist"
        )

    for cred_key, cred_value in credential.credentials.items():
        tasks.append(update_credential_field(db=db, credential=cred_key, new_value=cred_value, user_id=user_id))

    results = asyncio.gather(*tasks)

    return await results

async def update_credential_field(db: AsyncSession, credential: str, new_value: str, user_id: str) -> dict:
    match credential:
        case "username":
            result = await update_user_username(db=db, user_id=user_id, new_username=new_value)
            if result:
                return {"username_result" : "successfully changed"}
            else:
                return {"username_result": "username change failed"}
        case "key":
            result = await update_user_key(db=db, user_id=user_id, new_key=new_value)
            if result:
                return {"key_result": "successfully changed"}
            else:
                return {"key_result": "key change failed "}
        case "email":
            result = await update_user_email(db=db, user_id=user_id, new_email=new_value)
            if result:
                return {"email_result": "successfully changed"}
            else:
                return {"email_result": "email change failed"}
        case _:
            return {}

async def remove_user(db: AsyncSession, target_username: str) -> None:   

    result = await delete_user(db=db, target_username=target_username)
    if result is None:
        raise HTTPException(
            status_code=404,
            detail="The user does not exist",
        )

    if result is False:
        raise HTTPException(
            status_code=500,
            detail="An internal database error has occurred while deleting the user"
        )

async def list_administrators(db: AsyncSession):
    administrators = []
    results = await retrieve_admin_users(db=db)

    if results is False:
        raise HTTPException(
            status_code=500,
            detail="An internal database error has occured"
        )

    for result in results:
        administrators.append({"Name": result[0],
                               "ID": result[1],
                               "Email": result[2]}
                               )

    return results

async def list_all_users(db:AsyncSession):
    users = []
    results = await retrieve_all_users(db=db)

    if results is False:
        raise HTTPException(
            status_code=500,
            detail="An internal database error has occured"
        )

    for result in results:
        users.append({"Name": result[0],
                               "ID": result[1],
                               "Email": result[2],
                               "Role": result[3].value }
                               )

    return users