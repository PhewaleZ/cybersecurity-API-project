from .db_schema import User, Log
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import delete, update, select
from sqlalchemy.exc import SQLAlchemyError
async def add_user(db: AsyncSession, user_obj: User):
    try:
        async with db.begin():
                db.add(user_obj)
                await db.commit()
                await db.refresh(user_obj)
    except SQLAlchemyError:
        return False
    else:
        return True
#This will return the stored hash of that users password
async def retrieve_user_by_key(db: AsyncSession, key: str):
    try:

        query = select(User).where(User.key==key)
        result = await db.execute(query)
        result = result.scalar_one_or_none()
    except SQLAlchemyError:
        return None
    else:
        return result


#This returns the field in the users "is_admin" column
async def retrieve_user_authorization(db: AsyncSession, username: str):
    try:
        query = select(User.is_admin).where(User.username==username)
        result = await db.execute(query)
        result = result.scalar_one_or_none()
    except SQLAlchemyError:
        return None
    else:
        return result


async def delete_user(db: AsyncSession, target_username: str):
    try:
        query = delete(User).where(User.username==target_username)
        await db.execute(query)
        await db.commit()
    except SQLAlchemyError:
        return False
    else:
        return True


async def change_user_key(db: AsyncSession, target_username: str, new_key: str):
    try:
        query = update(User).where(User.username == target_username).values(user_key=new_key)
        await db.execute(query)
        await db.commit()
    except SQLAlchemyError:
        return False
    else:
        return True

async def change_user_privilege(db: AsyncSession, target_username: str, admn_privilege: bool):
    try:
        query = update(User).where(User.username == target_username).values(is_admin=admn_privilege)
        await db.execute(query)
        await db.commit()
    except SQLAlchemyError:
        return False
    else:
        return True

async def list_admin_users(db: AsyncSession):
    try:
        query = select(User.username, User.id).where(User.is_admin.is_(True))
        result = await db.execute(query)
        list_of_users = result.all()
    except SQLAlchemyError:
        return None
    else:
        return list_of_users

async def list_users(db: AsyncSession):
    try:
        query = select(User.username, User.id)
        result = await db.execute(query)
        list_of_users = result.all()
    except SQLAlchemyError:
        return None
    else:
        return list_of_users

async def search_user_id(db: AsyncSession, target_username: str):
    try:
        query = select(User.id).where(User.username == target_username)
        result = await db.execute(query)
        result = result.scalar_one_or_none()
    except SQLAlchemyError:
        return None
    else:
        return result

async def record_log(db: AsyncSession, log_obj: Log):
    try:
        db.add(log_obj)
        await db.commit()
        await db.refresh(log_obj)
    except SQLAlchemyError:
        return False
    else:
        return True

async def retrieve_all_logs(db: AsyncSession):
    try:
        query = select(Log.data, Log.timestamp, Log.user_id, Log.log_id)
        result = await db.execute(query)
        result = result.mappings().all()
    except SQLAlchemyError:
        return None
    else:
        return result

async def retrieve_user_logs(db: AsyncSession, target_userid: str):
    try:
        query = select(Log.data, Log.timestamp, Log.user_id, Log.log_id).where(Log.user_id == target_userid)
        result = await db.execute(query)
        result = result.mappings().all()
    except SQLAlchemyError:
        return None
    else:
        return result