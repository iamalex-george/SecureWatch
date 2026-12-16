from alembic import context
from pathlib import Path

from database.db import get_engine
from database.models import metadata
from database.settings import BASE_DIR, DATABASE_BACKEND, DATABASE_PATH


config = context.config
target_metadata = metadata


def _configure_kwargs():
    return {
        "target_metadata": target_metadata,
        "compare_type": True,
        "compare_server_default": True,
        "render_as_batch": DATABASE_BACKEND == "sqlite",
        "transaction_per_migration": True,
    }


def run_migrations_offline():
    """Render SQL using configured database settings without connecting."""
    engine = get_engine()
    context.configure(
        url=engine.url,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        **_configure_kwargs(),
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    """Run migrations on the configured SQLAlchemy connection."""
    if DATABASE_BACKEND == "sqlite":
        sqlite_path = Path(DATABASE_PATH).resolve()
        protected_paths = {
            (Path(BASE_DIR) / "database" / "securewatch.db").resolve(),
            (Path(BASE_DIR) / "database" / "securewatch-demo-seed.db").resolve(),
        }
        if sqlite_path in protected_paths:
            raise RuntimeError(
                "Alembic is refusing to migrate SecureWatch's protected "
                "working or demo-seed database. Configure an isolated or "
                "explicitly approved installation path instead."
            )

    engine = get_engine()
    with engine.connect() as connection:
        context.configure(connection=connection, **_configure_kwargs())

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
