from contextlib import asynccontextmanager
from collections.abc import Sequence
from .db_schema import User, Log
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import delete, update, select, cast, String
from sqlalchemy.exc import SQLAlchemyError, IntegrityError
from pyd_models import UserRole
from uuid import UUID
from datetime import datetime
from typing import Literal


Responses = Literal["SUCCESS", "DUPLICATE_ERROR", "DATABASE_ERROR", "NOT_FOUND_ERROR"]

@asynccontextmanager
async def _rollback_on_error(db: AsyncSession):
    try:
        yield
    except BaseException:
        await db.rollback()
        raise


async def create_user(db: AsyncSession, username: str, email: str, hashed_key: str, role: UserRole = UserRole.USER) -> tuple[bool, Responses]:
    user_obj = User(username=username, email=email, key=hashed_key, role=role)
    try:
        async with _rollback_on_error(db):
            db.add(user_obj)
            await db.commit()
            await db.refresh(user_obj)
    except IntegrityError as e:
        return False, "DUPLICATE_ERROR",
    
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, "SUCCESS"
    
async def retrieve_user_by_key(db: AsyncSession, key: str) -> tuple[bool, Responses | User]:
    try:
        async with _rollback_on_error(db):
            query = select(User).where(User.key==key)
            result = await db.execute(query)
            result = result.scalar_one_or_none()
            if result is None:
                return False, "NOT_FOUND_ERROR"

    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, result

async def retrieve_user_by_id(db: AsyncSession, user_id: str) -> tuple[bool, Responses | User]:
    try:
        async with _rollback_on_error(db):
            query = select(User).where(User.id==user_id)
            result = await db.execute(query)
            result = result.scalar_one_or_none()

            if result is None:
                return False, "NOT_FOUND_ERROR"
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, result

async def retrieve_user_by_username(db: AsyncSession, username: str) -> tuple[bool, Responses | User]:
    try:
        async with _rollback_on_error(db):
            query = select(User).where(User.username==username)
            result = await db.execute(query)
            result = result.scalar_one_or_none()
            if result is None:
                return False, "NOT_FOUND_ERROR"
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, result
    
async def update_user_username(db: AsyncSession, user_id: str, new_username: str) -> tuple[bool, Responses]:
    try:
        async with _rollback_on_error(db):
            query = update(User).where(User.id==user_id).values(username=new_username)
            await db.execute(query)
            await db.commit()
    except IntegrityError:
        return False, "DUPLICATE_ERROR"
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, "SUCCESS"

async def delete_user(db: AsyncSession, target_username: str) -> tuple[bool, Responses]:
    try:
        async with _rollback_on_error(db):
            query = delete(User).where(User.username==target_username).returning(User.id)
            result = await db.execute(query)
            await db.commit()

        if result.scalar_one_or_none() is None:
            return False, "NOT_FOUND_ERROR"
        
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, "SUCCESS"


async def update_user_key(db: AsyncSession, user_id: str, new_key: str) -> tuple[bool, Responses]:
    try:
        async with _rollback_on_error(db):
            query = update(User).where(User.id == user_id).values(key=new_key)
            await db.execute(query)
            await db.commit()
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, "SUCCESS"

async def update_user_email(db: AsyncSession, user_id: str, new_email: str) -> tuple[bool, Responses]:
    try:
        async with _rollback_on_error(db):
            query = update(User).where(User.id == user_id).values(email=new_email)
            await db.execute(query)
            await db.commit()
    except IntegrityError:
        return False, "DUPLICATE_ERROR"
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, "SUCCESS"

async def update_user_privilege(db: AsyncSession, target_username: str, role: UserRole) -> tuple[bool, Responses]:
    try:
        async with _rollback_on_error(db):
            query = update(User).where(User.username == target_username).values(role=role)
            await db.execute(query)
            await db.commit()
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, "SUCCESS"

async def retrieve_admin_users(db: AsyncSession) -> tuple[bool, Responses | Sequence[object]]:
    try:
        async with _rollback_on_error(db):
            query = select(User.username, User.id, User.email).where(User.role == UserRole.ADMIN)
            result = await db.execute(query)
            list_of_users = result.mappings().all()
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, list_of_users

async def retrieve_all_users(db: AsyncSession) -> tuple[bool, Responses | Sequence[object]]:
    try:
        async with _rollback_on_error(db):
            query = select(User.username, User.id, User.email, User.role)
            result = await db.execute(query)
            list_of_users = result.all()
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, list_of_users

async def retrieve_users(db: AsyncSession,
    name: str | None = None,
    email: str | None = None,
    user_id: UUID | None = None,
    created_after: datetime | None = None,
    created_before: datetime | None = None,
    order: Literal["asc", "desc", "dsc"] | None = None,
    limit: int | None = 30,
    offset: int | None = None) -> tuple[bool, Responses | Sequence[object]]:

    try:
        async with _rollback_on_error(db):
            query = select(User.id, User.username, User.creation_date, User.email, User.role)

            if name:
                escaped_name = name.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                query = query.where(User.username.ilike(f"%{escaped_name}%", escape="\\"))

            if email:
                escaped_email = email.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                query = query.where(User.email.ilike(f"%{escaped_email}%", escape="\\"))

            if user_id:
                escaped_user_id = str(user_id).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                query = query.where(cast(User.id, String).ilike(f"%{escaped_user_id}%", escape="\\"))

            if created_after:
                query = query.where(User.creation_date >= created_after)

            if created_before:
                query = query.where(User.creation_date <= created_before)

            if order == "asc":
                query = query.order_by(User.creation_date.asc())
            else:
                query = query.order_by(User.creation_date.desc())

            query = query.limit(limit).offset(offset)
            result = await db.execute(query)
            result = result.mappings().all()
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, result

async def search_user_id(db: AsyncSession, target_username: str) -> tuple[bool, Responses | UUID]:
    try:
        async with _rollback_on_error(db):
            query = select(User.id).where(User.username == target_username)
            result = await db.execute(query)
            result = result.scalar_one_or_none()
            if result is None:
                return False, "NOT_FOUND_ERROR"
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, result

async def record_log(db: AsyncSession, log_obj: Log) -> tuple[bool, Responses]:
    try:
        async with _rollback_on_error(db):
            db.add(log_obj)
            await db.commit()
            await db.refresh(log_obj)
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, "SUCCESS"

async def retrieve_all_logs(db: AsyncSession) -> tuple[bool, Responses | Sequence[object]]:
    try:
        async with _rollback_on_error(db):
            query = select(Log.data, Log.timestamp, Log.user_id, Log.log_id)
            result = await db.execute(query)
            result = result.mappings().all()
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, result

async def retrieve_user_logs(db: AsyncSession, target_userid: str) -> tuple[bool, Responses | Sequence[object]]:
    try:
        async with _rollback_on_error(db):
            query = select(Log.data, Log.timestamp, Log.user_id, Log.log_id).where(Log.user_id == target_userid)
            result = await db.execute(query)
            result = result.mappings().all()
    except SQLAlchemyError:
        return False, "DATABASE_ERROR"
    else:
        return True, result

    