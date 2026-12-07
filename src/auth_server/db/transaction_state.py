from __future__ import annotations

from abc import ABC
from collections.abc import Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Self, TypeVar

from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field

from auth_server.db.client import BaseDB, ensure_indexes, get_motor_client, required_index_names
from auth_server.mdq import MDQData
from auth_server.models.gnap import Access, GrantRequest, GrantResponse, Key, SubjectRequest
from auth_server.saml2 import SessionInfo
from auth_server.time_utils import utc_now
from auth_server.tls_fed_auth import MetadataEntity
from auth_server.utils import get_hex_uuid4

__author__ = "lundberg"

T = TypeVar("T", bound="TransactionState")

# Indexes marked "required" are the ones the store can not run without: expired transactions are only discarded by
# the TTL index (reads do not check expires_at) and the unique indexes prevent colliding references. The unique
# reference indexes become effective after the partialFilterExpression fix. The token-reference and
# continue-access-token indexes are for performance only, so a failure to set them up is logged and retried but does
# not stop the store from being used.
INDEXES: dict[str, dict[str, Any]] = {
    "auto-discard": {"key": [("expires_at", 1)], "expireAfterSeconds": 0, "required": True},
    "unique-transaction-id": {"key": [("transaction_id", 1)], "unique": True, "required": True},
    "unique-interaction-reference": {
        "key": [("interaction_reference", 1)],
        "unique": True,
        "partialFilterExpression": {"external_id": {"$type": "string"}},
        "required": True,
    },
    "unique-user-code": {
        "key": [("user_code", 1)],
        "unique": True,
        "partialFilterExpression": {"external_id": {"$type": "string"}},
        "required": True,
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

REQUIRED_INDEXES = required_index_names(INDEXES)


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
        # Index setup runs once per motor client (one per event loop and mongo uri) and is rechecked periodically,
        # not per request. Without the required indexes expired or colliding transactions could be used, so their
        # failure fails the request (fail closed).
        await ensure_indexes(db, indexes=INDEXES, required=REQUIRED_INDEXES)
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
