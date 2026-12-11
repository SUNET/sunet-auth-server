from __future__ import annotations

import logging
from abc import ABC
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Self, TypeVar

from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field
from pymongo import ReturnDocument

from auth_server.db.client import (
    BaseDB,
    IndexSetupError,
    ensure_indexes,
    get_motor_client,
    required_index_names,
)
from auth_server.mdq import MDQData
from auth_server.models.gnap import Access, GrantRequest, GrantResponse, Key, SubjectRequest
from auth_server.saml2 import SessionInfo
from auth_server.time_utils import utc_now
from auth_server.tls_fed_auth import MetadataEntity
from auth_server.utils import get_hex_uuid4

__author__ = "lundberg"

logger = logging.getLogger(__name__)

T = TypeVar("T", bound="TransactionState")

# Indexes marked "required" are the ones the store can not run without: expired transactions are only removed by
# the TTL index (reads and writes skip them, but they would stay stored) and the unique indexes prevent colliding
# references. The token-reference, continue-reference and continue-access-token indexes are for performance only, so
# a failure to set them up is logged and retried but does not stop the store from being used.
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

# The fields that finalizing a transaction changes (see CommonFlow.finalize_transaction and the steps before it when a
# transaction is continued), written by finalize_state. A field that is None in the state is removed.
_FINALIZE_FIELDS: tuple[str, ...] = (
    "flow_state",
    "flow_step",
    "proof_ok",
    "access_token_bound",
    "token_reference",
    "token_management_access_token",
    "expires_at",
)
# no interaction or continuation is allowed in finalized state, interact and continue_ are None and so removed
_FINALIZE_GRANT_RESPONSE_FIELDS: tuple[str, ...] = ("access_token", "subject", "interact", "continue_")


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


_LOGGABLE_STATE_FIELDS = frozenset(
    {"transaction_id", "flow_state", "auth_source", "flow_name", "flow_step", "created_at", "expires_at"}
)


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

    def __repr_args__(self: Self) -> Iterable[tuple[str | None, Any]]:
        """
        Only show fields that are safe to log, in repr() and str(). The state holds live tokens, interaction secrets
        and personal data of the user. A field not listed here is left out, so a new secret is never logged by default.
        """
        return [(name, value) for name, value in super().__repr_args__() if name in _LOGGABLE_STATE_FIELDS]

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

    def _lookup_filter(self: Self, spec: dict[str, Any]) -> dict[str, Any]:
        """
        Make every lookup of BaseDB._get_document_by_attr skip expired transactions.

        The TTL monitor removes expired transactions late (it runs about once a minute), so reads also filter on
        expires_at: an expired transaction is answered as not found, the same as one that was removed. Only
        transactions that have not expired count towards MultipleDocumentsReturned.
        """
        return self._not_expired(spec)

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
        the interaction, False if another one got there first or the transaction is no longer pending or has expired.

        The user code is removed when the interaction is started, so that it is single use: once a browser is bound
        the code is of no use to anyone else, and it does not stay in the user code index for the lifetime of a
        finalized transaction.
        """
        # a missing interaction_session_id also matches None, which is what an untouched transaction looks like
        # as the state is stored with exclude_none
        res = await self._coll.update_one(
            self._not_expired(
                {
                    "transaction_id": transaction_id,
                    "flow_state": FlowState.PENDING.value,
                    "interaction_session_id": None,
                }
            ),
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

    # Transactions are written whole only once, by insert_state. Every later write is a conditional update of the
    # fields it changes, with a filter on the state it expects. A request holding a stale copy of the transaction can
    # then neither undo what another request changed in the meantime (e.g. the browser binding, the single use user
    # code or a rotated continuation access token) nor recreate a transaction that was revoked. The TTL monitor
    # removes expired transactions late (it runs about once a minute), so the conditional updates also only match a
    # transaction that has not expired: an expired transaction is neither changed nor given a new lifetime.
    # A new lifetime is always counted from now, never added to the stored expires_at, so repeated writes can not
    # stack up lifetimes.

    @staticmethod
    def _expires_at(expires_in: timedelta) -> datetime:
        """now + expires_in, in the millisecond precision MongoDB stores, so that the state equals what is stored"""
        expires_at = utc_now() + expires_in
        return expires_at.replace(microsecond=expires_at.microsecond // 1000 * 1000)

    @staticmethod
    def _not_expired(filter_: dict[str, Any]) -> dict[str, Any]:
        return {**filter_, "expires_at": {"$gt": utc_now()}}

    async def insert_state(self: Self, state: TransactionState, expires_in: timedelta) -> None:
        """
        Store a new transaction.

        Raises DuplicateKeyError if a unique field (transaction id, user code or interaction reference) is already in
        use. The expires_at of the state is set to now + expires_in.
        """
        state.expires_at = self._expires_at(expires_in)
        await self._coll.insert_one(state.to_dict())

    async def _update(
        self: Self,
        filter_: dict[str, Any],
        set_: dict[str, Any],
        unset: dict[str, Any] | None = None,
        max_: dict[str, Any] | None = None,
    ) -> bool:
        """
        Update a stored transaction that has not expired, never insert one. Returns True if a transaction matched the
        filter.
        """
        update: dict[str, Any] = {"$set": set_}
        if unset:
            update["$unset"] = unset
        if max_:
            update["$max"] = max_
        res = await self._coll.update_one(self._not_expired(filter_), update, upsert=False)
        return res.matched_count == 1

    async def rotate_continue_access_token(
        self: Self, transaction_id: str, current: str, new: str
    ) -> Mapping[str, Any] | None:
        """
        Replace the continuation access token (RFC 9635 5.).

        Only the token that is currently stored can be rotated, so that a token is single use also with concurrent
        continuation requests. The lifetime of the transaction is not changed. Returns the stored transaction after the
        rotation, or None if the transaction is gone, expired, denied, finalized or the token was already rotated.
        """
        return await self._coll.find_one_and_update(
            self._not_expired(
                {
                    "transaction_id": transaction_id,
                    "continue_access_token": current,
                    # a denied transaction keeps its token, so the client can still remove it with DELETE /continue
                    "flow_state": {"$nin": [FlowState.DENIED.value, FlowState.FINALIZED.value]},
                }
            ),
            {
                "$set": {
                    "continue_access_token": new,
                    # the copy in the stored grant response, the state is stored without aliases
                    "grant_response.continue_.access_token.value": new,
                }
            },
            projection={"_id": False},
            return_document=ReturnDocument.AFTER,
            upsert=False,
        )

    async def set_saml_session_info(
        self: Self, transaction_id: str, session_info: SessionInfo, expires_in: timedelta
    ) -> bool:
        """
        Store the authenticated user of a pending transaction whose interaction has been started.

        The authenticated user is stored only once, it is never replaced. The lifetime is set to now + expires_in, but
        never shortened. Returns False if the transaction is gone, expired, no longer pending, its interaction was not
        started or it already has an authenticated user.
        """
        return await self._update(
            {
                "transaction_id": transaction_id,
                "flow_state": FlowState.PENDING.value,
                "interaction_session_id": {"$exists": True},
                "saml_session_info": {"$exists": False},
            },
            # serialized as the whole state is, see TransactionState.to_dict
            {"saml_session_info": session_info.model_dump(exclude_none=True)},
            max_={"expires_at": self._expires_at(expires_in)},
        )

    async def set_interaction_result(
        self: Self, transaction_id: str, interaction_session_id: str, flow_state: FlowState, expires_in: timedelta
    ) -> FlowState | None:
        """
        Store the user's decision for a pending transaction.

        Only the browser bound to the transaction can decide. Storing the same decision again succeeds (e.g. a
        double submitted consent form), a different decision does not. The lifetime is set to now + expires_in, but
        never shortened. Returns the flow state before the update, that is PENDING or flow_state if the decision was
        already stored, or None if the transaction is gone, expired, already decided otherwise or bound to another
        browser.
        """
        before = await self._coll.find_one_and_update(
            self._not_expired(
                {
                    "transaction_id": transaction_id,
                    "flow_state": {"$in": [FlowState.PENDING.value, flow_state.value]},
                    "interaction_session_id": interaction_session_id,
                }
            ),
            {"$set": {"flow_state": flow_state.value}, "$max": {"expires_at": self._expires_at(expires_in)}},
            projection={"flow_state": True},
            return_document=ReturnDocument.BEFORE,
            upsert=False,
        )
        if before is None:
            return None
        return FlowState(before["flow_state"])

    async def finalize_state(
        self: Self, state: TransactionState, continue_access_token: str, expires_in: timedelta
    ) -> bool:
        """
        Store the result of finalizing an approved transaction that is already stored.

        Only the fields that finalizing changes are written, with the values of state. The transaction must still be
        approved, not expired and hold continue_access_token, so that it is finalized only once and a revoked or
        expired transaction is not recreated. The expires_at of the state is set to now + expires_in. Returns False if
        the precondition failed.
        """
        state.expires_at = self._expires_at(expires_in)
        doc = state.to_dict()
        grant_response = doc.get("grant_response", {})
        set_: dict[str, Any] = {}
        unset: dict[str, Any] = {}
        for field in _FINALIZE_FIELDS:
            if field in doc:
                set_[field] = doc[field]
            else:
                unset[field] = ""
        for field in _FINALIZE_GRANT_RESPONSE_FIELDS:
            if field in grant_response:
                set_[f"grant_response.{field}"] = grant_response[field]
            else:
                unset[f"grant_response.{field}"] = ""
        return await self._update(
            {
                "transaction_id": state.transaction_id,
                "flow_state": FlowState.APPROVED.value,
                "continue_access_token": continue_access_token,
            },
            set_,
            unset=unset,
        )
