import asyncio
from os import getenv
from sqlalchemy.exc import IntegrityError
from utilities import engine,AsyncSessionLocal
from database.db_schema import Base, User
from pyd_models import UserRole
import hashlib

async def initialize_database() -> None:
    username = getenv("INITIAL_USERNAME", "")
    key = getenv("INITIAL_KEY", "")
    email = getenv("INITIAL_EMAIL", "")
    api_key = hashlib.sha256(key.encode())
    missing_values = [
        name
        for name, value in (
            ("INITIAL_USERNAME", username),
            ("INITIAL_KEY", api_key),
            ("INITIAL_EMAIL", email),
        )
        if not value
    ]
    if missing_values:
        raise ValueError(f"Missing required environment values: {', '.join(missing_values)}")

    if len(username) >= 15:
        raise ValueError("INITIAL_USERNAME must be shorter than 15 characters")


        
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        user = User(
            username=username,
            key=key,
            email=email,
            role=UserRole.ADMIN,
        )

        try:
            db.add(user)
            await db.commit()
        except IntegrityError:
            print("The credentials provided in the database already exist")
            await db.rollback()

    print("Tables have been created\n" \
    "WARNING: Ensure that after the creation of this first account, A new account is created and this is deleted ")

if __name__ == "__main__":
    try:
        asyncio.run(initialize_database())
    except ValueError as error:
        raise SystemExit(f"The database initialization script failed: {error}") from error