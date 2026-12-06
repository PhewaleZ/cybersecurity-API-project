import asyncio
from os import getenv
import bcrypt
from sqlalchemy.exc import IntegrityError
from utilities import engine,AsyncSessionLocal
from database.db_schema import Base, User
from pyd_models import UserRole


async def initialize_database() -> None:
    username = getenv("INITIAL_USERNAME", "")
    password = getenv("INITIAL_KEY", "")
    email = getenv("INITIAL_EMAIL", "")

    missing_values = [
        name
        for name, value in (
            ("INITIAL_USERNAME", username),
            ("INITIAL_KEY", password),
            ("INITIAL_EMAIL", email),
        )
        if not value
    ]
    if missing_values:
        raise ValueError(f"Missing required environment values: {', '.join(missing_values)}")

    if len(username) >= 15:
        raise ValueError("INITIAL_USERNAME must be shorter than 15 characters")

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"), bcrypt.gensalt()
    ).decode("utf-8")

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        user = User(
            username=username,
            key=password_hash,
            email=email,
            role=UserRole.ADMIN,
        )

        try:
            db.add(user)
            await db.commit()
        except IntegrityError:
            # The bootstrap account may already exist when initialization is rerun.
            await db.rollback()

    print("Tables have been created")

if __name__ == "__main__":
    try:
        asyncio.run(initialize_database())
    except ValueError as error:
        raise SystemExit(f"The database initialization script failed: {error}") from error