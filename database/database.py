from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine, AsyncSession
from dotenv import load_dotenv
from os import getenv

load_dotenv()
POSTGRES_PASS = getenv("POSTGRES_PASS")
DATABASE_NAME = getenv("DATABASE_NAME")
POSTGRES_USER =  getenv("POSTGRES_USER")
POSTGRES_HOSTNAME = getenv("POSTGRES_HOSTNAME")
DATABASE_URL = f"postgresql+psycopg://{POSTGRES_USER}:{POSTGRES_PASS}@{POSTGRES_HOSTNAME}:5432/{DATABASE_NAME}"


engine = create_async_engine(DATABASE_URL, echo=False)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    autoflush=False,
    expire_on_commit=False,
)


async def get_db():
    async with AsyncSessionLocal() as db:
        yield db