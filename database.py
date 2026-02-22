from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine, AsyncSession
from models import Base
import asyncio
import logging

logger = logging.getLogger(__name__)


DATABASE_URL = (
    "postgresql+asyncpg://admin:admin@localhost:5432/port_scanner?ssl=disable"
)

engine = create_async_engine(DATABASE_URL, echo=True, future=True)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def init_db():
    """Create tables"""
    logging.info("Started creating database tables")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logging.info("Finished creating database tables")


if __name__ == "__main__":
    asyncio.run(init_db())
