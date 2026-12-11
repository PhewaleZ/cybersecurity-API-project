import bcrypt
from database.db_functions import retrieve_user_by_key
from fastapi import Header
from exc_helper.exc_helpers import authentication_exc
from sqlalchemy.ext.asyncio import AsyncSession
from utilities import get_db
from fastapi import Depends
from database.db_schema import User
async def authenticate_user(db: AsyncSession = Depends(get_db), APIKey: str = Header(...)) -> dict:
    recieved_key = bcrypt.checkpw()
    user_in_db = await retrieve_user_by_key(db=db, key=recieved_key.decode())
    
    if not isinstance(user_in_db, User):
        authentication_exc()
    
    assert user_in_db is not None
    return {"username": user_in_db.username, "user_id": user_in_db.id, "role": user_in_db.role}

    