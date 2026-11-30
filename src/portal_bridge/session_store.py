"""Stateless session storage for AWS Lambda invocations.

Because AWS Lambda containers can recycle or scale horizontally at any time,
portal session cookies/state must be persisted outside process memory (DynamoDB
with TTL in production, InMemorySessionStore strictly for offline tests).
"""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class PortalSessionRecord:
    session_key: str
    portal: str
    cookies: dict[str, str]
    username: str
    expires_at: int
    mode: str = "sandbox"

    def is_expired(self, now: int | None = None) -> bool:
        current = int(time.time()) if now is None else now
        return current >= self.expires_at


class SessionStore(ABC):
    """Interface for persisting portal session cookies across Lambda invocations."""

    @abstractmethod
    def save(self, record: PortalSessionRecord) -> None:
        """Persist a session record."""

    @abstractmethod
    def load(self, session_key: str) -> PortalSessionRecord | None:
        """Load an active (non-expired) session record, or None if missing/expired."""

    @abstractmethod
    def delete(self, session_key: str) -> None:
        """Remove a session record."""


class InMemorySessionStore(SessionStore):
    """Test double for offline unit tests (never used for multi-container prod)."""

    def __init__(self) -> None:
        self._items: dict[str, PortalSessionRecord] = {}

    def save(self, record: PortalSessionRecord) -> None:
        self._items[record.session_key] = record

    def load(self, session_key: str) -> PortalSessionRecord | None:
        record = self._items.get(session_key)
        if record is None or record.is_expired():
            self._items.pop(session_key, None)
            return None
        return record

    def delete(self, session_key: str) -> None:
        self._items.pop(session_key, None)


class DynamoDBSessionStore(SessionStore):
    """Production stateless session store backed by AWS DynamoDB with TTL."""

    def __init__(self, table_name: str, region_name: str = "eu-north-1", table: Any | None = None) -> None:
        self.table_name = table_name
        if table is not None:
            self._table = table
        else:
            import boto3

            resource = boto3.resource("dynamodb", region_name=region_name)
            self._table = resource.Table(table_name)

    def save(self, record: PortalSessionRecord) -> None:
        self._table.put_item(
            Item={
                "session_key": record.session_key,
                "portal": record.portal,
                "cookies_json": json.dumps(record.cookies),
                "username": record.username,
                "mode": record.mode,
                "expires_at": int(record.expires_at),
            }
        )

    def load(self, session_key: str) -> PortalSessionRecord | None:
        resp = self._table.get_item(Key={"session_key": session_key})
        item = resp.get("Item")
        if not item:
            return None
        record = PortalSessionRecord(
            session_key=item["session_key"],
            portal=item["portal"],
            cookies=json.loads(item.get("cookies_json", "{}")),
            username=item.get("username", ""),
            mode=item.get("mode", "sandbox"),
            expires_at=int(item["expires_at"]),
        )
        if record.is_expired():
            return None
        return record

    def delete(self, session_key: str) -> None:
        self._table.delete_item(Key={"session_key": session_key})
