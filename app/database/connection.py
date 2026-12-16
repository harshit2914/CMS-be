"""Database connection: engine and sessions. PostgreSQL only: tenant isolation relies on its row-level security."""
from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker


def make_engine(database_url: str):
    if not database_url.startswith("postgresql"):
        raise RuntimeError("DATABASE_URL must be a PostgreSQL URL: tenant isolation needs row-level security.")
    # Bound lock waits so contended transactions cannot wedge worker threads.
    return create_engine(database_url, connect_args={"options": "-c lock_timeout=15000"}, pool_pre_ping=True)


def make_session_factory(engine) -> sessionmaker:
    return sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def session_scope(factory: sessionmaker):
    """One transaction: committed when the block ends, rolled back on any error."""
    session: Session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
