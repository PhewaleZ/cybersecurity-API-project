from contextlib import asynccontextmanager
from .db_schema import User, Log
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import delete, update, select
from sqlalchemy.exc import SQLAlchemyError, IntegrityError,NoResultFound
from pyd_models import UserRole
from uuid6 import UUID
from datetime import datetime
from typing import Literal

@asynccontextmanager
async def _rollback_on_error(db: AsyncSession):
    try:
        yield
    except BaseException:
        await db.rollback()
        raise


async def add_user(db: AsyncSession, username: str, email: str, hashed_key: str, role: UserRole = UserRole.USER):
    user_obj = User(username=username, email=email, key=hashed_key, role=role)
    try:
        async with _rollback_on_error(db):
            db.add(user_obj)
            await db.commit()
            await db.refresh(user_obj)
    except IntegrityError:
        return False, "Duplicate Values"
    
    except SQLAlchemyError:
        return False, False
    else:
        return True, None
#This will return the stored hash of that users password
async def retrieve_user_by_key(db: AsyncSession, key: str):
    try:
        async with _rollback_on_error(db):
            query = select(User).where(User.key==key)
            result = await db.execute(query)
            result = result.scalar_one_or_none()
    except SQLAlchemyError:
        return False
    else:
        return result

async def retrieve_user_by_id(db: AsyncSession, user_id: str):
    try:
        async with _rollback_on_error(db):
            query = select(User).where(User.id==user_id)
            result = await db.execute(query)
            result = result.scalar_one_or_none()
    except SQLAlchemyError:
        return False
    else:
        return result

async def retrieve_user_by_username(db: AsyncSession, username: str):
    try:
        async with _rollback_on_error(db):
            query = select(User).where(User.username==username)
            result = await db.execute(query)
            result = result.scalar_one_or_none()
    except SQLAlchemyError:
        return False
    else:
        return result
async def update_user_username(db: AsyncSession, user_id: str, new_username: str):
    try:
        async with _rollback_on_error(db):
            query = update(User).where(User.id==user_id).values(username=new_username)
            await db.execute(query)
            await db.commit()
    except SQLAlchemyError:
        return False
    else:
        return True

# This returns the user's role.
async def retrieve_user_authorization(db: AsyncSession, username: str):
    try:
        async with _rollback_on_error(db):
            query = select(User.role).where(User.username==username)
            result = await db.execute(query)
            result = result.scalar_one_or_none()
    except SQLAlchemyError:
        return False
    else:
        return result


async def delete_user(db: AsyncSession, target_username: str):
    try:
        async with _rollback_on_error(db):
            query = delete(User).where(User.username==target_username)
            await db.execute(query)
            await db.commit()
    except NoResultFound:
        return None
    except SQLAlchemyError:
        return False
    else:
        return True


async def update_user_key(db: AsyncSession, user_id: str, new_key: str):
    try:
        async with _rollback_on_error(db):
            query = update(User).where(User.id == user_id).values(user_key=new_key)
            await db.execute(query)
            await db.commit()
    except SQLAlchemyError:
        return False
    else:
        return True

async def update_user_email(db: AsyncSession, user_id: str, new_email: str):
    try:
        async with _rollback_on_error(db):
            query = update(User).where(User.id == user_id).values(email=new_email)
            await db.execute(query)
            await db.commit()
    except SQLAlchemyError:
        return False
    else:
        return True

async def update_user_privilege(db: AsyncSession, target_username: str, role: UserRole):
    try:
        async with _rollback_on_error(db):
            query = update(User).where(User.username == target_username).values(role=role)
            await db.execute(query)
            await db.commit()
    except SQLAlchemyError:
        return False
    else:
        return True

async def retrieve_admin_users(db: AsyncSession):
    try:
        async with _rollback_on_error(db):
            query = select(User.username, User.id, User.email).where(User.role == UserRole.ADMIN)
            result = await db.execute(query)
            list_of_users = result.all()
    except SQLAlchemyError:
        return False
    else:
        return list_of_users

async def retrieve_all_users(db: AsyncSession):
    try:
        async with _rollback_on_error(db):
            query = select(User.username, User.id, User.email, User.role)
            result = await db.execute(query)
            list_of_users = result.all()
    except SQLAlchemyError:
        return False
    else:
        return list_of_users

async def retrieve_users(db: AsyncSession,
    name: str | None = None,
    email: str | None = None,
    user_id: UUID | None = None,
    created_after: datetime | None = None,
    created_before: datetime | None = None,
    order: Literal["asc", "dsc"] | None = None,
    limit: int | None = 30,
    offset: int | None = None):

    if name:
        query = select(User.id, User.username, User.creation_date, User.email, User.role).where(User.username.ilike(f"%{name}%"))

    if email:
        query = select(User.id, User.username, User.creation_date, User.email, User.role).where(User.email.ilike(f"%{email}%"))

    if user_id:
        query = select(User.id, User.username, User.creation_date, User.email, User.role).where(User.id.ilike(f"%{user_id}%"))

    if created_after:
        query = select(User.id, User.username, User.creation_date, User.email, User.role).where(User.creation_date > created_after)

    if created_before:
        query = select(User.id, User.username, User.creation_date, User.email, User.role).where(User.creation_date < created_before)

    try:
        async with _rollback_on_error(db):
            query = query.order_by(User.creation_date.asc()) if order == "asc" else query.order_by(User.creation_date.dsc()) # pyright: ignore[reportPossiblyUnboundVariable]
            #At the beginning of the endpoint a default offset is provided if no value for the offset field is provided by the user.
            query = query.limit(limit=limit).offset(offset=offset)
            result = await db.execute(query)
            result = result.mappings().all()
    except SQLAlchemyError:
        return False
    else:
        return result

async def search_user_id(db: AsyncSession, target_username: str):
    try:
        async with _rollback_on_error(db):
            query = select(User.id).where(User.username == target_username)
            result = await db.execute(query)
            result = result.scalar_one_or_none()
    except SQLAlchemyError:
        return False
    else:
        return result

async def record_log(db: AsyncSession, log_obj: Log):
    try:
        async with _rollback_on_error(db):
            db.add(log_obj)
            await db.commit()
            await db.refresh(log_obj)
    except SQLAlchemyError:
        return False
    else:
        return True

async def retrieve_all_logs(db: AsyncSession):
    try:
        async with _rollback_on_error(db):
            query = select(Log.data, Log.timestamp, Log.user_id, Log.log_id)
            result = await db.execute(query)
            result = result.mappings().all()
    except SQLAlchemyError:
        return False
    else:
        return result

async def retrieve_user_logs(db: AsyncSession, target_userid: str):
    try:
        async with _rollback_on_error(db):
            query = select(Log.data, Log.timestamp, Log.user_id, Log.log_id).where(Log.user_id == target_userid)
            result = await db.execute(query)
            result = result.mappings().all()
    except SQLAlchemyError:
        return False
    else:
        return result

    