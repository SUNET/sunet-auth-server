from __future__ import annotations

import logging
from abc import ABC
from collections.abc import Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Self, TypeVar

from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field

from auth_server.db.client import BaseDB, IndexSetupError, ensure_indexes, get_motor_client, required_index_names
from auth_server.mdq import MDQData
from auth_server.models.gnap import Access, GrantRequest, GrantResponse, Key, SubjectRequest
from auth_server.saml2 import SessionInfo
from auth_server.time_utils import utc_now
from auth_server.tls_fed_auth import MetadataEntity
from auth_server.utils import get_hex_uuid4

__author__ = "lundberg"

logger = logging.getLogger(__name__)

T = TypeVar("T", bound="TransactionState")

# Indexes marked "required" are the ones the store can not run without: expired transactions are only discarded by
# the TTL index (reads do not check expires_at) and the unique indexes prevent colliding references. The
# token-reference, continue-reference and continue-access-token indexes are for performance only, so a failure to set
# them up is logged and retried but does not stop the store from being used.
# setup_indexes compares index names only, so a changed definition needs a new name. The unique reference indexes were
# renamed to -v2 when their partialFilterExpression was fixed (it filtered on a field that does not exist, so nothing
# was indexed); the old names are dropped as unknown indexes on the first setup.
INDEXES: dict[str, dict[str, Any]] = {
    "auto-discard": {"key": [("expires_at", 1)], "expireAfterSeconds": 0, "required": True},
    "unique-transaction-id": {"key": [("transaction_id", 1)], "unique": True, "required": True},
    "unique-interaction-reference-v2": {
        "key": [("interaction_reference", 1)],
        "unique": True,
        "partialFilterExpression": {"interaction_reference": {"$type": "string"}},
        "required": True,
    },
    "unique-user-code-v2": {
        "key": [("user_code", 1)],
        "unique": True,
        "partialFilterExpression": {"user_code": {"$type": "string"}},
        "required": True,
    },
    # Not unique: transactions stored by older versions may share an 8 character continue reference, and a unique
    # index could not be built over them. New references are 128 bit random values, and a lookup that matches more
    # than one transaction is answered as not found.
    "continue-reference": {
        "key": [("continue_reference", 1)],
        "partialFilterExpression": {"continue_reference": {"$type": "string"}},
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

# The unique index of each field that _migrate_unique_fields prepares the data for
_UNIQUE_REFERENCE_INDEXES: dict[str, str] = {
    "user_code": "unique-user-code-v2",
    "interaction_reference": "unique-interaction-reference-v2",
}

# The user code and its copies in the stored grant response, removed together when the user code is no longer usable
_USER_CODE_FIELDS: dict[str, str] = {
    "user_code": "",
    "grant_response.interact.user_code": "",
    "grant_response.interact.user_code_uri": "",
}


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
        await ensure_indexes(db, indexes=INDEXES, required=REQUIRED_INDEXES, before_setup=db._migrate_unique_fields)
        return db

    async def _migrate_unique_fields(self: Self) -> None:
        """
        Make documents stored by older versions fit the unique user code and interaction reference indexes.

        Older versions kept the user code for the lifetime of a transaction and did not prevent duplicate values, so
        the unique indexes could not be built over their documents. This runs before every index setup, also rechecks,
        as older instances may still be writing (and dropping the indexes) during a rolling deploy. The work for a
        field is only done when its unique index is missing, that is when the index is about to be built: while it
        exists there can be no duplicates, and the duplicate search would scan every document holding the field.

        - The user code is removed from transactions that are no longer waiting for an interaction to be started, as
          it is single use (see start_interaction).
        - A user code or interaction reference held by more than one transaction is removed from all of them. Such a
          lookup is already answered as not found, so those transactions could not be continued with it anyway.

        Only counts are logged, never the values, as they are live credentials.
        """
        existing = await self._coll.index_information()
        missing = {field for field, index_name in _UNIQUE_REFERENCE_INDEXES.items() if index_name not in existing}
        if not missing:
            return
        try:
            # duplicates first: clearing used codes first would leave a pending transaction as the only holder of a
            # code shared with a started one, and the old code would then open the pending transaction
            for field in sorted(missing):
                await self._remove_duplicates(field)
            if "user_code" in missing:
                await self._remove_used_user_codes()
        except Exception as e:
            # the unique indexes are missing and will not be built without the migration: report them as failed so
            # that a store that was good before fails closed instead of being used without them
            raise IndexSetupError(
                f"{self!s} migration for the unique indexes failed",
                failed={_UNIQUE_REFERENCE_INDEXES[field] for field in missing},
            ) from e

    async def _remove_used_user_codes(self: Self) -> None:
        res = await self._coll.update_many(
            {
                # matches the partial filter of the user code index so that the index can be used
                "user_code": {"$type": "string"},
                "$or": [
                    {"flow_state": {"$ne": FlowState.PENDING.value}},
                    {"interaction_session_id": {"$exists": True}},
                ],
            },
            {"$unset": _USER_CODE_FIELDS},
        )
        if res.modified_count:
            logger.warning(f"{self!s} removed the user code from {res.modified_count} started or finished transactions")

    async def _remove_duplicates(self: Self, field: str) -> None:
        pipeline: list[dict[str, Any]] = [
            {"$match": {field: {"$type": "string"}}},
            {"$group": {"_id": f"${field}", "count": {"$sum": 1}}},
            {"$match": {"count": {"$gt": 1}}},
        ]
        duplicates = [doc["_id"] async for doc in self._coll.aggregate(pipeline)]
        if not duplicates:
            return
        unset = _USER_CODE_FIELDS if field == "user_code" else {field: ""}
        res = await self._coll.update_many({field: {"$in": duplicates}}, {"$unset": unset})
        logger.warning(
            f"{self!s} removed {field} from {res.modified_count} transactions sharing {len(duplicates)} "
            f"duplicated values"
        )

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

        The user code is removed when the interaction is started, so that it is single use: once a browser is bound
        the code is of no use to anyone else, and it does not stay in the user code index for the lifetime of a
        finalized transaction.
        """
        # a missing interaction_session_id also matches None, which is what an untouched transaction looks like
        # as the state is stored with exclude_none
        res = await self._coll.update_one(
            {"transaction_id": transaction_id, "interaction_session_id": None},
            {
                "$set": {
                    "interaction_session_id": interaction_session_id,
                    "interaction_csrf_token": interaction_csrf_token,
                },
                # also the copies in the stored grant response
                "$unset": _USER_CODE_FIELDS,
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
