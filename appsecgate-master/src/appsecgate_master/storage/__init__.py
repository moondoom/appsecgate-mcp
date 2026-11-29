"""Хранилище master-БД: SQLite, миграции, stores (по классу на модуль)."""

from __future__ import annotations

from appsecgate_master.storage.db import Database
from appsecgate_master.storage.stores.aggregates import AggregateStore
from appsecgate_master.storage.stores.approvals import ApprovalStore
from appsecgate_master.storage.stores.audit import AuditLogStore
from appsecgate_master.storage.stores.auth import AuthStore
from appsecgate_master.storage.stores.events import MasterEventStore
from appsecgate_master.storage.stores.knowledge import KnowledgeStore
from appsecgate_master.storage.stores.operational import OperationalStore
from appsecgate_master.storage.stores.patterns import PatternStore
from appsecgate_master.storage.stores.scan_runs import ScanRunsStore

__all__ = [
    "AggregateStore",
    "ApprovalStore",
    "AuditLogStore",
    "AuthStore",
    "Database",
    "KnowledgeStore",
    "MasterEventStore",
    "OperationalStore",
    "PatternStore",
    "ScanRunsStore",
]


async def init_schema(db: Database) -> None:
    """Создаёт все таблицы/индексы/триггеры master-БД (schema_version 1).

    Порядок: auth (ADR-0025), audit_log (на неё ссылается events-приём),
    events, aggregates, knowledge, scan_runs + advisory (ADR-0011),
    pattern_library (ADR-0011 §7).
    """
    await AuthStore(db).init_schema()
    await AuditLogStore(db).init_schema()
    await MasterEventStore(db).init_schema()
    await AggregateStore(db).init_schema()
    await ApprovalStore(db).init_schema()
    await KnowledgeStore(db).init_schema()
    await ScanRunsStore(db).init_schema()
    await OperationalStore(db).init_schema()
    await PatternStore(db).init_schema()
