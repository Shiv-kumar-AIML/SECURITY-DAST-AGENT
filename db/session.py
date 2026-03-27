"""
Database Session Management for the enterprise DAST system.
Provides async SQLAlchemy engine and session factory.
"""

import os
from contextlib import contextmanager, asynccontextmanager
from typing import Optional, AsyncGenerator, Generator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.pool import QueuePool

try:
    from sqlalchemy.ext.asyncio import (
        create_async_engine,
        AsyncSession,
        async_sessionmaker,
    )
    ASYNC_AVAILABLE = True
except ImportError:
    ASYNC_AVAILABLE = False

from .models import Base


class Database:
    """
    Database connection manager with support for both sync and async operations.
    """

    def __init__(
        self,
        database_url: Optional[str] = None,
        echo: bool = False,
        pool_size: int = 5,
        max_overflow: int = 10,
    ):
        self.database_url = database_url or os.getenv(
            "DATABASE_URL",
            "sqlite:///./dast_agent.db"
        )
        self.echo = echo
        self.pool_size = pool_size
        self.max_overflow = max_overflow

        # Determine database type
        self.is_sqlite = self.database_url.startswith("sqlite")
        self.is_postgres = self.database_url.startswith("postgresql")

        # Initialize engines
        self._engine = None
        self._async_engine = None
        self._session_factory = None
        self._async_session_factory = None

    @property
    def engine(self):
        """Get or create the synchronous engine."""
        if self._engine is None:
            self._engine = self._create_sync_engine()
        return self._engine

    @property
    def async_engine(self):
        """Get or create the async engine."""
        if self._async_engine is None:
            self._async_engine = self._create_async_engine()
        return self._async_engine

    def _create_sync_engine(self):
        """Create the synchronous SQLAlchemy engine."""
        engine_kwargs = {
            "echo": self.echo,
        }

        if not self.is_sqlite:
            engine_kwargs.update({
                "poolclass": QueuePool,
                "pool_size": self.pool_size,
                "max_overflow": self.max_overflow,
                "pool_pre_ping": True,
            })
        else:
            # SQLite-specific settings
            engine_kwargs["connect_args"] = {"check_same_thread": False}

        engine = create_engine(self.database_url, **engine_kwargs)

        # Enable foreign keys for SQLite
        if self.is_sqlite:
            @event.listens_for(engine, "connect")
            def set_sqlite_pragma(dbapi_conn, connection_record):
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()

        return engine

    def _create_async_engine(self):
        """Create the async SQLAlchemy engine."""
        if not ASYNC_AVAILABLE:
            raise RuntimeError(
                "Async SQLAlchemy not available. Install with: pip install sqlalchemy[asyncio]"
            )

        # Convert URL for async driver
        async_url = self.database_url
        if self.is_postgres:
            async_url = self.database_url.replace(
                "postgresql://",
                "postgresql+asyncpg://"
            )
        elif self.is_sqlite:
            async_url = self.database_url.replace(
                "sqlite://",
                "sqlite+aiosqlite://"
            )

        engine_kwargs = {
            "echo": self.echo,
        }

        if not self.is_sqlite:
            engine_kwargs.update({
                "pool_size": self.pool_size,
                "max_overflow": self.max_overflow,
            })

        return create_async_engine(async_url, **engine_kwargs)

    @property
    def session_factory(self) -> sessionmaker:
        """Get the synchronous session factory."""
        if self._session_factory is None:
            self._session_factory = sessionmaker(
                bind=self.engine,
                autocommit=False,
                autoflush=False,
                expire_on_commit=False,
            )
        return self._session_factory

    @property
    def async_session_factory(self):
        """Get the async session factory."""
        if self._async_session_factory is None:
            if not ASYNC_AVAILABLE:
                raise RuntimeError("Async SQLAlchemy not available")
            self._async_session_factory = async_sessionmaker(
                bind=self.async_engine,
                class_=AsyncSession,
                autocommit=False,
                autoflush=False,
                expire_on_commit=False,
            )
        return self._async_session_factory

    def create_tables(self):
        """Create all database tables."""
        Base.metadata.create_all(bind=self.engine)

    async def create_tables_async(self):
        """Create all database tables asynchronously."""
        async with self.async_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    def drop_tables(self):
        """Drop all database tables."""
        Base.metadata.drop_all(bind=self.engine)

    @contextmanager
    def session(self) -> Generator[Session, None, None]:
        """
        Context manager for synchronous database sessions.

        Usage:
            with db.session() as session:
                session.query(ScanModel).all()
        """
        session = self.session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    @asynccontextmanager
    async def async_session(self) -> AsyncGenerator[AsyncSession, None]:
        """
        Context manager for async database sessions.

        Usage:
            async with db.async_session() as session:
                await session.execute(select(ScanModel))
        """
        session = self.async_session_factory()
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()

    def close(self):
        """Close all database connections."""
        if self._engine:
            self._engine.dispose()
        if self._async_engine:
            # Note: async engine should be closed in async context
            pass

    async def close_async(self):
        """Close all async database connections."""
        if self._async_engine:
            await self._async_engine.dispose()


# Global database instance
_database: Optional[Database] = None


def get_database() -> Database:
    """Get the global database instance."""
    global _database
    if _database is None:
        _database = Database()
    return _database


def set_database(db: Database):
    """Set the global database instance."""
    global _database
    _database = db


def init_database(
    database_url: Optional[str] = None,
    echo: bool = False,
    create_tables: bool = True,
) -> Database:
    """
    Initialize and configure the database.

    Args:
        database_url: Database connection URL
        echo: Enable SQL logging
        create_tables: Create tables on init

    Returns:
        Configured Database instance
    """
    db = Database(database_url=database_url, echo=echo)

    if create_tables:
        db.create_tables()

    set_database(db)
    return db


# FastAPI dependency helpers
def get_db_session() -> Generator[Session, None, None]:
    """
    FastAPI dependency for synchronous database sessions.

    Usage:
        @app.get("/scans")
        def list_scans(session: Session = Depends(get_db_session)):
            return session.query(ScanModel).all()
    """
    db = get_database()
    session = db.session_factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


async def get_async_db_session() -> AsyncGenerator[AsyncSession, None]:
    """
    FastAPI dependency for async database sessions.

    Usage:
        @app.get("/scans")
        async def list_scans(session: AsyncSession = Depends(get_async_db_session)):
            result = await session.execute(select(ScanModel))
            return result.scalars().all()
    """
    db = get_database()
    async with db.async_session() as session:
        yield session
