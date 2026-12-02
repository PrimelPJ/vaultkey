"""
tests/test_rds_user_adapter.py

RDSUserAdapter must connect with the OLD password (the database has not
been changed yet) and must quote the username as an identifier.
"""

from __future__ import annotations

import sys
import types
from unittest.mock import MagicMock

import pytest

from src.rotator.adapters.rds import RDSUserAdapter

CURRENT = {
    "engine": "postgres",
    "host": "db.example.com",
    "port": 5432,
    "username": "app_user",
    "password": "old-password",
    "dbname": "myapp",
}


def _fake_psycopg2(monkeypatch):
    pg = types.ModuleType("psycopg2")
    pg.connect = MagicMock()
    sql = types.ModuleType("psycopg2.sql")

    class Identifier:
        def __init__(self, name):
            self.name = name

    class SQL:
        def __init__(self, text):
            self.text = text

        def format(self, ident):
            return self.text.replace("{}", '"' + ident.name + '"')

    sql.SQL, sql.Identifier = SQL, Identifier
    pg.sql = sql
    monkeypatch.setitem(sys.modules, "psycopg2", pg)
    monkeypatch.setitem(sys.modules, "psycopg2.sql", sql)
    return pg


def test_postgres_connects_with_old_password_and_quotes_username(monkeypatch):
    pg = _fake_psycopg2(monkeypatch)
    adapter = RDSUserAdapter()
    new = adapter.generate_secret(CURRENT)
    assert new["password"] != "old-password"

    adapter.update_target(new)

    assert pg.connect.call_args.kwargs["password"] == "old-password"
    cur = pg.connect.return_value.cursor.return_value.__enter__.return_value
    query, params = cur.execute.call_args.args
    assert query == 'ALTER USER "app_user" WITH PASSWORD %s'
    assert params == (new["password"],)
    pg.connect.return_value.commit.assert_called_once()
    pg.connect.return_value.close.assert_called_once()


def test_mysql_connects_with_old_password(monkeypatch):
    my = types.ModuleType("pymysql")
    my.connect = MagicMock()
    monkeypatch.setitem(sys.modules, "pymysql", my)
    adapter = RDSUserAdapter()
    new = adapter.generate_secret({**CURRENT, "engine": "mysql", "port": 3306})

    adapter.update_target(new)

    assert my.connect.call_args.kwargs["password"] == "old-password"
    cur = my.connect.return_value.cursor.return_value.__enter__.return_value
    assert cur.execute.call_args.args[1] == ("app_user", new["password"])


def test_update_target_without_generate_secret_fails_closed(monkeypatch):
    _fake_psycopg2(monkeypatch)
    adapter = RDSUserAdapter()
    with pytest.raises(ValueError, match="Current credentials"):
        adapter.update_target(CURRENT)


def test_unsupported_engine_raises():
    adapter = RDSUserAdapter()
    with pytest.raises(ValueError, match="Unsupported engine"):
        adapter.update_target({**CURRENT, "engine": "oracle"})
