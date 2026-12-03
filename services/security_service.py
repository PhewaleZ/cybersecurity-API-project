import bcrypt
from database.db_functions import retrieve_user_by_key
from fastapi import HTTPException, Header
from sqlalchemy.ext.asyncio import AsyncSession
from pyd_models import IPRequest,FileHashRequest, DomainRequest, URLRequest

async def authenticate_user(db: AsyncSession, APIKey: str = Header(...)) -> dict:
    recieved_key = bcrypt.hashpw(APIKey.encode(), bcrypt.gensalt())
    user_in_db = await retrieve_user_by_key(db=db, key=str(recieved_key))
    
    if not user_in_db:
         raise HTTPException(
                    status_code=401,
                    detail="The key in the http request is invalid"
                    )
    else:
        assert user_in_db is not None
        return {"username": user_in_db.username, "user_id": user_in_db.id, "is_admin": user_in_db.is_admin}