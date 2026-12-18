"""Unit tests for startup configuration validation and logging."""

from __future__ import annotations

import asyncio
import logging

import pytest

import app as app_module
import memory as memory_module


@pytest.fixture()
def tmp_data_dir(tmp_path, monkeypatch):
    """Redirect DATA_DIR so lifespan's ensure_data_dir() doesn't touch the real filesystem."""
    monkeypatch.setattr(memory_module, "DATA_DIR", tmp_path)
    monkeypatch.setattr(app_module, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(app_module, "DATA_ENCRYPTION_KEY", "configured-in-test")
    return tmp_path


async def _run_lifespan_startup():
    """Enter the lifespan context manager (startup phase only)."""
    ctx = app_module.lifespan(app_module.app)
    await ctx.__aenter__()
    await ctx.__aexit__(None, None, None)


def test_startup_fails_when_webhook_secret_not_set(tmp_data_dir, monkeypatch):  # noqa: ARG001
    """The app refuses to start without WEBHOOK_SECRET."""
    monkeypatch.setattr(app_module, "PHONE_HASH_SALT", "salt")
    monkeypatch.setattr(app_module, "WEBHOOK_SECRET", "")

    with pytest.raises(RuntimeError, match="WEBHOOK_SECRET is not configured"):
        asyncio.run(_run_lifespan_startup())


def test_info_when_webhook_secret_is_set(tmp_data_dir, monkeypatch, caplog):  # noqa: ARG001
    """Successful startup logs that webhook signature verification is enabled."""
    monkeypatch.setattr(app_module, "PHONE_HASH_SALT", "salt")
    monkeypatch.setattr(app_module, "WEBHOOK_SECRET", "some-secret-value")

    with caplog.at_level(logging.DEBUG, logger="bridge"):
        asyncio.run(_run_lifespan_startup())

    assert any(
        "Webhook signature verification: enabled" in rec.message
        and rec.levelno == logging.INFO
        for rec in caplog.records
    ), "Expected an INFO message about webhook verification being enabled"


def test_startup_refuses_plaintext_storage_by_default(tmp_data_dir, monkeypatch):  # noqa: ARG001
    monkeypatch.setattr(app_module, "PHONE_HASH_SALT", "salt")
    monkeypatch.setattr(app_module, "WEBHOOK_SECRET", "secret")
    monkeypatch.setattr(app_module, "DATA_ENCRYPTION_KEY", "")
    monkeypatch.setattr(app_module, "ALLOW_PLAINTEXT_STORAGE", False)

    with pytest.raises(RuntimeError, match="DATA_ENCRYPTION_KEY"):
        asyncio.run(_run_lifespan_startup())


def test_startup_allows_explicit_plaintext_opt_out(tmp_data_dir, monkeypatch, caplog):  # noqa: ARG001
    monkeypatch.setattr(app_module, "PHONE_HASH_SALT", "salt")
    monkeypatch.setattr(app_module, "WEBHOOK_SECRET", "secret")
    monkeypatch.setattr(app_module, "DATA_ENCRYPTION_KEY", "")
    monkeypatch.setattr(app_module, "ALLOW_PLAINTEXT_STORAGE", True)

    with caplog.at_level(logging.WARNING, logger="bridge"):
        asyncio.run(_run_lifespan_startup())

    assert any("stored unencrypted" in rec.message for rec in caplog.records)
