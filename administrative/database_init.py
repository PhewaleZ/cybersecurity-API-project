import asyncio
from sqlalchemy.exc import IntegrityError
from utilities import engine,AsyncSessionLocal, get_config_settings
from database.db_schema import Base, User
from pyd_models import UserRole
import hashlib

async def initialize_database() -> None:
    username = get_config_settings().INITIAL_USERNAME
    key = get_config_settings().INITIAL_KEY
    email = get_config_settings().INITIAL_EMAIL
    api_key = hashlib.sha256(key.encode())

    #The env's existence is checked prior to this point

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        user = User(
            username=username,
            key=api_key,
            email=email,
            role=UserRole.ADMIN,
        )

        try:
            db.add(user)
            await db.commit()
        except IntegrityError:
            print("The credentials provided in the database already exist")
            await db.rollback()

    print("Tables have been created")

if __name__ == "__main__":
    try:
        asyncio.run(initialize_database())
    except ValueError as error:
        raise SystemExit(f"The database initialization script failed: {error}") from error