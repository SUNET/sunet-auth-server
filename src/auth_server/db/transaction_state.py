from __future__ import annotations

import asyncio
import time
import weakref
from abc import ABC
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Self, TypeVar

from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field

from auth_server.db.client import BaseDB, get_motor_client
from auth_server.mdq import MDQData
from auth_server.models.gnap import Access, GrantRequest, GrantResponse, Key, SubjectRequest
from auth_server.saml2 import SessionInfo
from auth_server.time_utils import utc_now
from auth_server.tls_fed_auth import MetadataEntity
from auth_server.utils import get_hex_uuid4

__author__ = "lundberg"

T = TypeVar("T", bound="TransactionState")

INDEXES: dict[str, dict[str, Any]] = {
    "auto-discard": {"key": [("expires_at", 1)], "expireAfterSeconds": 0},
    "unique-transaction-id": {"key": [("transaction_id", 1)], "unique": True},
    "unique-interaction-reference": {
        "key": [("interaction_reference", 1)],
        "unique": True,
        "partialFilterExpression": {"external_id": {"$type": "string"}},
    },
    "unique-user-code": {
        "key": [("user_code", 1)],
        "unique": True,
        "partialFilterExpression": {"external_id": {"$type": "string"}},
    },
    "token-reference": {
        "key": [("token_reference", 1)],
        "partialFilterExpression": {"token_reference": {"$type": "string"}},
    },
    "continue-access-token": {
        "key": [("continue_access_token", 1)],
        "partialFilterExpression": {"continue_access_token": {"$type": "string"}},
    },
}


# Per motor client index setup state, keyed by id(client). Motor/pymongo clients hash and compare by value (seeds and
# options), so two distinct clients for the same uri are equal and a WeakSet/WeakKeyDictionary would merge them.
# Entries are removed when the client is garbage collected, so a reused id can not match a dead client.
# The lock is created lazily inside the running loop (a motor client is bound to one loop) so it is never bound to
# another loop than the one using the client.
@dataclass
class _IndexState:
    client_ref: weakref.ref[AsyncIOMotorClient]
    lock: asyncio.Lock | None = None
    indexed: bool = False
    retry_after: float = 0.0  # time.monotonic() value before which a failed setup is not retried


INDEX_RETRY_INTERVAL = 60.0  # seconds between index setup attempts after a failed attempt


_index_states: dict[int, _IndexState] = {}


def _get_index_state(client: AsyncIOMotorClient) -> _IndexState:
    key = id(client)
    state = _index_states.get(key)
    if state is None or state.client_ref() is not client:
        state = _IndexState(client_ref=weakref.ref(client))
        _index_states[key] = state
        weakref.finalize(client, _forget_index_state, key, state)
    return state


def _forget_index_state(key: int, state: _IndexState) -> None:
    if _index_states.get(key) is state:
        del _index_states[key]


async def get_transaction_state_db() -> TransactionStateDB | None:
    mongo_client = await get_motor_client()
    if mongo_client is not None:
        return await TransactionStateDB.init(db_client=mongo_client)
    return None


class FlowState(StrEnum):
    PROCESSING = "processing"
    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    FINALIZED = "finalized"


class AuthSource(StrEnum):
    INTERACTION = "interaction"
    CONFIG = "config"
    MDQ = "mdq"
    TLSFED = "tlsfed"
    CA = "ca"
    TEST = "test"


class TransactionState(BaseModel, ABC):
    transaction_id: str = Field(default_factory=get_hex_uuid4)
    flow_state: FlowState = Field(default=FlowState.PROCESSING)
    grant_request: GrantRequest
    grant_response: GrantResponse = Field(default_factory=GrantResponse)
    key_reference: str | None = None
    proof_ok: bool = False
    requested_access: list[str | Access] = Field(default_factory=list)
    requested_subject: SubjectRequest = Field(default_factory=SubjectRequest)
    saml_session_info: SessionInfo | None = None
    interaction_reference: str | None = None
    # binds the interaction to the browser that started it, and its consent form to that browser
    interaction_session_id: str | None = None
    interaction_csrf_token: str | None = None
    user_code: str | None = None
    continue_reference: str | None = None
    continue_access_token: str | None = None
    token_reference: str | None = None
    token_management_access_token: str | None = None
    # True if the issued access token is bound to the client key, False for bearer tokens
    access_token_bound: bool = False
    # meta
    auth_source: AuthSource | None = None
    flow_name: str
    flow_step: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime = Field(default_factory=utc_now)  # default to now, set new expire_at when saving the state

    @classmethod
    def from_dict(cls: type[T], state: Mapping[str, Any]) -> T:
        return cls(**state)

    def to_dict(self: Self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


class TestState(TransactionState):
    auth_source: AuthSource = AuthSource.TEST


class InteractionState(TransactionState):
    auth_source: AuthSource = AuthSource.INTERACTION


class ConfigState(TransactionState):
    auth_source: AuthSource = AuthSource.CONFIG
    config_claims: dict[str, Any] = Field(default_factory=dict)


class MetadataState(TransactionState):
    keys_from_metadata: list[Key] = Field(default_factory=list)


class MDQState(MetadataState):
    auth_source: AuthSource = AuthSource.MDQ
    mdq_data: MDQData | None = None


class TLSFEDState(MetadataState):
    auth_source: AuthSource = AuthSource.TLSFED
    entity: MetadataEntity | None = None


class CAState(TransactionState):
    auth_source: AuthSource = AuthSource.CA
    issuer_common_name: str | None = None
    client_common_name: str | None = None
    client_organization_name: str | None = None
    client_country_code: str | None = None
    organization_id: str | None = None


class TransactionStateDB(BaseDB):
    def __init__(self: Self, db_client: AsyncIOMotorClient) -> None:
        super().__init__(db_client=db_client, db_name="auth_server", collection="transaction_states")

    @classmethod
    async def init(cls: type[TransactionStateDB], db_client: AsyncIOMotorClient) -> TransactionStateDB:
        db = cls(db_client=db_client)
        # Index setup runs once per motor client (one per event loop and mongo uri), not per request.
        # Note: operator-added indexes are dropped by setup_indexes at process start only.
        state = _get_index_state(db_client)
        if state.indexed or time.monotonic() < state.retry_after:
            return db
        if state.lock is None:
            state.lock = asyncio.Lock()
        async with state.lock:
            if not state.indexed and time.monotonic() >= state.retry_after:
                # exceptions propagate and are not cached; a False result (an index operation failed, already
                # logged) is retried at most every INDEX_RETRY_INTERVAL seconds
                if await db.setup_indexes(indexes=INDEXES):
                    state.indexed = True
                else:
                    state.retry_after = time.monotonic() + INDEX_RETRY_INTERVAL
        return db

    async def get_document_by_transaction_id(self: Self, transaction_id: str) -> Mapping[str, Any] | None:
        return await self._get_document_by_attr("transaction_id", transaction_id)

    async def get_state_by_transaction_id(self: Self, transaction_id: str) -> TransactionState | None:
        doc = await self.get_document_by_transaction_id(transaction_id=transaction_id)
        if not doc:
            return None
        return TransactionState.from_dict(state=doc)

    async def get_document_by_interaction_reference(self: Self, interaction_reference: str) -> Mapping[str, Any] | None:
        return await self._get_document_by_attr("interaction_reference", interaction_reference)

    async def get_document_by_continue_reference(self: Self, continue_reference: str) -> Mapping[str, Any] | None:
        return await self._get_document_by_attr("continue_reference", continue_reference)

    async def get_document_by_token_reference(self: Self, token_reference: str) -> Mapping[str, Any] | None:
        return await self._get_document_by_attr("token_reference", token_reference)

    async def get_document_by_continue_access_token(self: Self, continue_access_token: str) -> Mapping[str, Any] | None:
        return await self._get_document_by_attr("continue_access_token", continue_access_token)

    async def get_state_by_user_code(self: Self, user_code: str) -> TransactionState | None:
        doc = await self._get_document_by_attr("user_code", user_code)
        if not doc:
            return None
        return TransactionState.from_dict(state=doc)

    async def start_interaction(
        self: Self, transaction_id: str, interaction_session_id: str, interaction_csrf_token: str
    ) -> bool:
        """
        Bind an interaction to the browser that started it.

        The update is conditional on no other browser having started the interaction already, so that concurrent
        requests for the same transaction can not overwrite each other's binding. Returns True if this call started
        the interaction, False if another one got there first.
        """
        # a missing interaction_session_id also matches None, which is what an untouched transaction looks like
        # as the state is stored with exclude_none
        res = await self._coll.update_one(
            {"transaction_id": transaction_id, "interaction_session_id": None},
            {
                "$set": {
                    "interaction_session_id": interaction_session_id,
                    "interaction_csrf_token": interaction_csrf_token,
                }
            },
        )
        return res.modified_count == 1

    async def remove_state(self: Self, transaction_id: str) -> None:
        await self.remove_document({"transaction_id": transaction_id})

    async def save(self: Self, state: TransactionState, expires_in: timedelta) -> bool:
        state.expires_at = state.expires_at + expires_in
        test_doc = {"transaction_id": state.transaction_id}
        res = await self._coll.replace_one(test_doc, state.to_dict(), upsert=True)
        return res.acknowledged
