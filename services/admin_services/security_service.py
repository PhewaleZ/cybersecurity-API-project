from database.db_functions import retrieve_user_by_key
from fastapi import Header
from exc_helper.exc_helpers import authentication_exc, internal_database_exc
from sqlalchemy.ext.asyncio import AsyncSession
from utilities import get_db
from fastapi import Depends
from database.db_schema import User
import hashlib

async def authenticate_user(db: AsyncSession = Depends(get_db), APIKey: str = Header(...)) -> dict:
    key = hashlib.sha256(APIKey.encode()).hexdigest()
    user_in_db = await retrieve_user_by_key(db=db, key=key)

    if not user_in_db[0] and user_in_db[1] == "DATABASE_ERROR":
        internal_database_exc()

    if not user_in_db[0] and user_in_db[1] == "NOT_FOUND_ERROR":
        authentication_exc()

    assert isinstance(user_in_db[1], User)
    user = user_in_db[1]
    
    return {"username": user.username, "user_id": user.id, "role": user.role}

