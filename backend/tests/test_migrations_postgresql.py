"""Migrations on PostgreSQL: the whole chain, and the way the app runs it (Req 13.13).

Until 0.19.3 three defects kept the chain from running on PostgreSQL, none of
them visible on SQLite, where the suite runs:

- two boolean columns were given integer defaults (``sa.text("1")``,
  ``sa.text("0")``), which PostgreSQL refuses;
- 630af2701d55 wrote ``NEVER_SCANNED`` into the ``scan_status`` enum type
  before any revision had added that label;
- ``upgrade_to_head`` opened the transaction itself, so every revision that
  adds an enum label -- ``autocommit_block()``, which must own the
  transaction -- failed with a bare ``AssertionError``. That one reached real
  deployments: a PostgreSQL database created before those revisions could not
  be upgraded across them.

Real installs mostly never ran the chain (an empty database is created from
the ORM and stamped), which is how all three stayed hidden. The first two
tests here run everywhere: one renders the whole chain as PostgreSQL SQL
offline, the other pins that ``upgrade_to_head`` never hands Alembic an open
transaction. The rest run the chain on a real server, and only where
``CVEDECK_TEST_POSTGRES_URL`` names a throwaway database: CI starts one.
"""

from __future__ import annotations

import io
import os
import re

import pytest
from alembic import command
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

from app.data import migrations_runtime as mr

# ---------------------------------------------------------------- everywhere


def test_the_whole_chain_renders_as_valid_postgresql(monkeypatch):
    """Validates Req 13.13 offline, no server: every revision as PostgreSQL would get it."""
    monkeypatch.setenv("CVEDECK_DB_URL", "postgresql+psycopg://render:only@localhost/render")
    cfg = mr.alembic_config()
    buffer = io.StringIO()
    cfg.output_buffer = buffer
    command.upgrade(cfg, "head", sql=True)
    sql = buffer.getvalue()

    assert "CREATE TYPE scan_status" in sql, "the chain did not render"
    # PostgreSQL refuses an integer default on a boolean column.
    assert not re.search(r"BOOLEAN\s+DEFAULT\s+'?[01]'?\b", sql, re.IGNORECASE), re.findall(
        r".{0,80}BOOLEAN\s+DEFAULT\s+'?[01]'?.{0,20}", sql, re.IGNORECASE
    )
    # A label must exist in the enum type before anything writes it.
    added = sql.find("ALTER TYPE scan_status ADD VALUE IF NOT EXISTS 'NEVER_SCANNED'")
    written = sql.find("SET last_scan_status = 'NEVER_SCANNED'")
    assert added != -1 and written != -1 and added < written


@pytest.mark.parametrize("state", ["empty", "pre-alembic", "managed"])
def test_upgrade_to_head_never_hands_alembic_an_open_transaction(tmp_path, monkeypatch, state):
    """Validates Req 13.13: ``autocommit_block()`` asserts that Alembic owns the transaction."""
    engine = create_engine(f"sqlite:///{(tmp_path / 'db.sqlite').as_posix()}")
    if state != "empty":
        with engine.connect() as connection:
            cfg = mr.alembic_config()
            cfg.attributes["connection"] = connection
            command.upgrade(cfg, mr.BASELINE_REVISION)
            connection.commit()
        if state == "pre-alembic":
            with engine.begin() as connection:
                connection.execute(text("DROP TABLE alembic_version"))

    seen: list[tuple[str, bool]] = []
    for name in ("stamp", "upgrade"):
        real = getattr(command, name)

        def spy(cfg, *args, _real=real, _name=name, **kwargs):
            seen.append((_name, cfg.attributes["connection"].in_transaction()))
            return _real(cfg, *args, **kwargs)

        monkeypatch.setattr(mr.command, name, spy)

    mr.upgrade_to_head(engine)
    engine.dispose()

    assert seen, "upgrade_to_head ran no Alembic command"
    assert all(not open_ for _name, open_ in seen), seen


# ---------------------------------------------------------- on a real server

_PG_URL = os.environ.get("CVEDECK_TEST_POSTGRES_URL")

requires_postgres = pytest.mark.skipif(
    not _PG_URL, reason="CVEDECK_TEST_POSTGRES_URL is not set (CI sets it)"
)


@pytest.fixture()
def pg_engine():
    url = make_url(_PG_URL)
    # These tests drop the schema. Refuse anything that is not plainly a
    # throwaway database, whatever the variable was set to.
    if not (url.database or "").endswith("_test"):
        pytest.fail(f"refusing to drop the schema of {url.database!r}: its name must end in _test")
    engine = create_engine(url)
    with engine.begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    yield engine
    engine.dispose()


def _upgrade_to(engine, revision: str) -> None:
    with engine.connect() as connection:
        cfg = mr.alembic_config()
        cfg.attributes["connection"] = connection
        command.upgrade(cfg, revision)
        connection.commit()


def _schema(engine):
    inspector = inspect(engine)
    columns = {
        table: sorted((c["name"], c["nullable"]) for c in inspector.get_columns(table))
        for table in inspector.get_table_names()
        if table != "alembic_version"
    }
    with engine.connect() as connection:
        enums = {
            name: set(labels)
            for name, labels in connection.execute(
                text(
                    "SELECT t.typname, array_agg(e.enumlabel) FROM pg_type t "
                    "JOIN pg_enum e ON e.enumtypid = t.oid GROUP BY t.typname"
                )
            )
        }
        version = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
    return columns, enums, version


def _head() -> str:
    from alembic.script import ScriptDirectory

    return ScriptDirectory.from_config(mr.alembic_config()).get_current_head()


@requires_postgres
def test_an_empty_postgresql_database_is_created_and_stamped(pg_engine):
    mr.upgrade_to_head(pg_engine)
    assert _schema(pg_engine)[2] == _head()


@requires_postgres
@pytest.mark.parametrize(
    "start",
    [
        pytest.param(None, id="pre-alembic: the whole chain"),
        pytest.param("c3d9e1f27a60", id="managed: across every enum label"),
    ],
)
def test_a_migrated_postgresql_database_matches_a_fresh_one(pg_engine, start):
    """Validates Req 13.13: the chain, run as the app runs it, ends where create_all does."""
    mr.upgrade_to_head(pg_engine)
    fresh_columns, fresh_enums, _ = _schema(pg_engine)

    with pg_engine.begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    if start is None:
        _upgrade_to(pg_engine, mr.BASELINE_REVISION)
        with pg_engine.begin() as connection:
            connection.execute(text("DROP TABLE alembic_version"))
    else:
        _upgrade_to(pg_engine, start)

    mr.upgrade_to_head(pg_engine)
    columns, enums, version = _schema(pg_engine)

    assert version == _head()
    assert columns == fresh_columns
    # FeedStatus.SKIPPED is never persisted (app/enums.py), so no revision adds
    # the label; only create_all carries it. Every other label must match.
    fresh_enums["feed_status"].discard("SKIPPED")
    assert {name: labels - enums.get(name, set()) for name, labels in fresh_enums.items()} == {
        name: set() for name in fresh_enums
    }
