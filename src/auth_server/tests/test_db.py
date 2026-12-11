import asyncio
import gc
import time
from collections.abc import Collection, Mapping
from contextlib import AbstractContextManager
from datetime import datetime, timedelta
from typing import Any, Self
from unittest import IsolatedAsyncioTestCase, TestCase
from unittest.mock import AsyncMock, Mock, patch

import pytest
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import MongoClient
from pymongo.errors import AutoReconnect, DuplicateKeyError, OperationFailure, ServerSelectionTimeoutError

from auth_server.db.client import (
    INDEX_ERROR_RETRY_INTERVAL,
    INDEX_NOT_FOUND_ERROR_CODE,
    INDEX_RECHECK_INTERVAL,
    INDEX_RETRY_INTERVAL,
    BaseDB,
    IndexSetupError,
    IndexState,
    MongoUnavailable,
    MultipleDocumentsReturned,
    _finalized_clients,
    _index_states,
    clear_index_states,
    get_index_state,
)
from auth_server.db.mongo_cache import MongoCache
from auth_server.db.proof_nonce import INDEXES as INDEXES_PROOF_NONCE
from auth_server.db.proof_nonce import ProofNonceDB
from auth_server.db.transaction_state import (
    INDEXES,
    REQUIRED_INDEXES,
    FlowState,
    TestState,
    TransactionStateDB,
    get_transaction_state_db,
)
from auth_server.models.gnap import (
    AccessTokenFlags,
    AccessTokenRequest,
    AccessTokenResponse,
    Client,
    Continue,
    ContinueAccessToken,
    GrantRequest,
    InteractionResponse,
    Key,
    Proof,
    ProofMethod,
    UserCodeURI,
)
from auth_server.saml2 import AuthnInfo, NameID, SAMLAttributes, SessionInfo
from auth_server.testing import MongoTemporaryInstance
from auth_server.time_utils import utc_now

__author__ = "lundberg"


def _frozen_time(now: float) -> AbstractContextManager[Any]:
    """Freeze the clock of the index setup back-off only, not the event loop or pymongo"""
    return patch("auth_server.db.client.time", Mock(monotonic=Mock(return_value=now)))


def _ms(dt: datetime) -> datetime:
    """MongoDB stores datetimes with millisecond precision"""
    return dt.replace(microsecond=dt.microsecond // 1000 * 1000)


def _test_state() -> TestState:
    now = _ms(utc_now())
    return TestState(
        flow_name="TestFlow",
        grant_request=GrantRequest(
            client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
            access_token=AccessTokenRequest(flags=[AccessTokenFlags.BEARER]),
        ),
        created_at=now,
        expires_at=now,
    )


class TestBaseDB(IsolatedAsyncioTestCase):
    async def asyncSetUp(self: Self) -> None:
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.db_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        self.base_db = BaseDB(db_client=self.db_client, db_name="test", collection="test_collection", safe_writes=True)
        # add documents
        self.doc_count = 200
        await self.base_db._coll.insert_many(
            [{"unique_key": f"value_{i}", "key": "test"} for i in range(self.doc_count)]
        )

    async def asyncTearDown(self: Self) -> None:
        await self.base_db._drop_whole_collection()

    async def test_get_all_docs(self: Self) -> None:
        docs = [doc async for doc in self.base_db._get_all_docs()]
        assert len(docs) == self.doc_count

    async def test_get_document_by_attr(self: Self) -> None:
        doc = await self.base_db._get_document_by_attr(attr="unique_key", value="value_25")
        assert doc is not None
        assert list(doc.keys()) == ["_id", "unique_key", "key"]
        assert doc["unique_key"] == "value_25"
        assert doc["key"] == "test"

        with pytest.raises(MultipleDocumentsReturned):
            await self.base_db._get_document_by_attr(attr="key", value="test")

    async def test_get_documents_by_attr(self: Self) -> None:
        docs = [doc async for doc in self.base_db._get_documents_by_attr(attr="unique_key", value="value_25")]
        assert list(docs[0].keys()) == ["_id", "unique_key", "key"]
        assert docs[0]["unique_key"] == "value_25"
        assert docs[0]["key"] == "test"

        docs = [doc async for doc in self.base_db._get_documents_by_attr(attr="key", value="test")]
        assert len(docs) == self.doc_count

    async def def_get_documents_by_filter_fields(self: Self) -> None:
        doc_gen = self.base_db._get_documents_by_filter(
            spec={"unique_key": "value_25"}, fields={"unique_key": True, "key": True}
        )
        docs = [doc async for doc in doc_gen]
        assert docs[0] == {"unique_key": "value_25", "key": "test"}

    async def def_get_documents_by_filter_skip(self: Self) -> None:
        doc_gen = self.base_db._get_documents_by_filter(spec={"key": "test"}, skip=10)
        docs = [doc async for doc in doc_gen]
        assert docs[0]["unique_id"] == "value_9"

    async def test_get_documents_by_filter_limit(self: Self) -> None:
        doc_gen = self.base_db._get_documents_by_filter(spec={"key": "test"}, limit=10)
        docs = [doc async for doc in doc_gen]
        assert len(docs) == 10

    async def test_db_count(self: Self) -> None:
        count = await self.base_db.db_count()
        assert count == self.doc_count

    async def test_db_count_spec(self: Self) -> None:
        count = await self.base_db.db_count(spec={"unique_key": "value_25"})
        assert count == 1

    async def test_db_count_limit(self: Self) -> None:
        count = await self.base_db.db_count(spec={"key": "test"}, limit=1)
        assert count == 1

    async def test_remove_document_spec(self: Self) -> None:
        res = await self.base_db.remove_document(spec_or_id={"unique_key": "value_25"})
        assert res is True
        doc = await self.base_db._get_document_by_attr(attr="unique_key", value="value_25")
        assert doc is None

    async def test_remove_document_id(self: Self) -> None:
        doc = await self.base_db._get_document_by_attr(attr="unique_key", value="value_25")
        assert doc is not None
        res = await self.base_db.remove_document(spec_or_id=doc["_id"])
        assert res is True
        doc = await self.base_db._get_document_by_attr(attr="unique_key", value="value_25")
        assert doc is None

    async def test_setup_indexes(self: Self) -> None:
        indexes = {
            "unique-unique_key": {"key": [("unique_key", 1)], "unique": True},
        }
        assert await self.base_db.setup_indexes(indexes) == set()
        with pytest.raises(DuplicateKeyError):
            await self.base_db._coll.insert_one({"unique_key": "value_25"})

        # change index
        indexes = {
            "unique_key": {"key": [("unique_key", 1)]},
        }
        assert await self.base_db.setup_indexes(indexes) == set()
        await self.base_db._coll.insert_one({"unique_key": "value_25"})

    async def test_setup_indexes_returns_failed_names(self: Self) -> None:
        indexes = {
            "first": {"key": [("unique_key", 1)]},
            "second": {"key": [("key", 1)]},
        }
        with patch(
            "motor.motor_asyncio.AsyncIOMotorCollection.create_index",
            AsyncMock(side_effect=OperationFailure("index build failed")),
        ):
            assert await self.base_db.setup_indexes(indexes) == {"first", "second"}

    async def test_setup_indexes_index_not_found_on_drop_is_success(self: Self) -> None:
        await self.base_db._coll.create_index([("key", 1)], name="stale")
        with patch(
            "motor.motor_asyncio.AsyncIOMotorCollection.drop_index",
            AsyncMock(side_effect=OperationFailure("index not found", code=INDEX_NOT_FOUND_ERROR_CODE)),
        ):
            assert await self.base_db.setup_indexes({}) == set()

    async def test_setup_indexes_other_drop_failure_is_returned(self: Self) -> None:
        await self.base_db._coll.create_index([("key", 1)], name="stale")
        with patch(
            "motor.motor_asyncio.AsyncIOMotorCollection.drop_index",
            AsyncMock(side_effect=OperationFailure("not authorized", code=13)),
        ):
            assert await self.base_db.setup_indexes({}) == {"stale"}

    async def test_setup_indexes_create_exception_keeps_failed_names(self: Self) -> None:
        indexes = {
            "first": {"key": [("unique_key", 1)]},
            "second": {"key": [("key", 1)]},
            "third": {"key": [("other", 1)]},
        }
        cause = AutoReconnect("connection reset")
        mock_create = AsyncMock(side_effect=[OperationFailure("index build failed"), cause])
        with (
            patch("motor.motor_asyncio.AsyncIOMotorCollection.create_index", mock_create),
            pytest.raises(IndexSetupError) as exc_info,
        ):
            await self.base_db.setup_indexes(indexes)
        # first failed, second raised and third was not reached
        assert exc_info.value.failed == {"first", "second", "third"}
        assert exc_info.value.__cause__ is cause
        assert exc_info.value.connectivity is True
        assert mock_create.call_count == 2
        assert exc_info.value.drops_completed is True

    async def test_setup_indexes_drop_exception_marks_missing_indexes_failed(self: Self) -> None:
        await self.base_db._coll.create_index([("key", 1)], name="stale")
        await self.base_db._coll.create_index([("unique_key", 1)], name="present")
        indexes = {
            "present": {"key": [("unique_key", 1)]},
            "missing": {"key": [("other", 1)]},
        }
        with (
            patch(
                "motor.motor_asyncio.AsyncIOMotorCollection.drop_index",
                AsyncMock(side_effect=KeyError("boom")),
            ),
            pytest.raises(IndexSetupError) as exc_info,
        ):
            await self.base_db.setup_indexes(indexes)
        # the stale index whose drop raised is not counted, the index not yet created is
        assert exc_info.value.failed == {"missing"}
        assert isinstance(exc_info.value.__cause__, KeyError)
        assert exc_info.value.connectivity is False
        assert exc_info.value.drops_completed is False

    async def test_setup_indexes_without_drop_unknown_keeps_unknown_index(self: Self) -> None:
        await self.base_db._coll.create_index([("key", 1)], name="unknown")
        indexes = {"unique-unique_key": {"key": [("unique_key", 1)], "unique": True}}
        assert await self.base_db.setup_indexes(indexes, drop_unknown=False) == set()
        current = await self.base_db._coll.index_information()
        assert "unknown" in current
        assert "unique-unique_key" in current

    async def test_setup_indexes_drops_named_indexes_without_drop_unknown(self: Self) -> None:
        await self.base_db._coll.create_index([("key", 1)], name="stale")
        await self.base_db._coll.create_index([("unique_key", 1)], name="unknown")
        # names that do not exist are skipped
        assert await self.base_db.setup_indexes({}, drop_unknown=False, drop={"stale", "absent"}) == set()
        current = await self.base_db._coll.index_information()
        assert "stale" not in current
        assert "unknown" in current

    async def test_setup_indexes_does_not_pass_required_marker(self: Self) -> None:
        mock_create = AsyncMock()
        with patch("motor.motor_asyncio.AsyncIOMotorCollection.create_index", mock_create):
            assert await self.base_db.setup_indexes(INDEXES) == set()
        assert mock_create.call_count == len(INDEXES)
        for call in mock_create.call_args_list:
            assert "required" not in call.kwargs
        assert mock_create.call_args_list[0].kwargs == {"expireAfterSeconds": 0, "name": "auto-discard"}
        assert INDEXES["auto-discard"]["required"] is True  # constant not mutated


class TestMongoCache(IsolatedAsyncioTestCase):
    async def asyncSetUp(self: Self) -> None:
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.db_client: MongoClient = MongoClient(self.mongo_db.uri, tz_aware=True)
        self.mongo_cache = MongoCache(
            db_client=self.db_client, db_name="test", collection="test_collection", expire_after=timedelta(minutes=5)
        )
        # Setup test entry
        self.test_key = "test_key"
        self.test_value = "test value"
        self.mongo_cache[self.test_key] = self.test_value

    async def asyncTearDown(self: Self) -> None:
        self.mongo_cache._db._drop_whole_collection()

    async def test_set_get_item(self: Self) -> None:
        value = {
            "test string": "some string",
            "test bool": True,
            "test list": [1, 2, 3],
            "test dict": {"key": "value"},
        }
        self.mongo_cache[self.test_key] = value
        assert self.mongo_cache.get(self.test_key) == value
        assert self.mongo_cache[self.test_key] == value

    async def test_iter(self: Self) -> None:
        res = [item for item in self.mongo_cache]
        assert len(res) == 1
        assert res[0] == self.test_value

    async def test_len(self: Self) -> None:
        assert len(self.mongo_cache) == 1

    async def test_del(self: Self) -> None:
        del self.mongo_cache[self.test_key]
        assert (self.test_key in self.mongo_cache) is False

    async def test_contains(self: Self) -> None:
        assert (self.test_key in self.mongo_cache) is True

    async def test_items(self: Self) -> None:
        for key, value in self.mongo_cache.items():
            assert key == self.test_key
            assert value == self.test_value

    async def test_keys(self: Self) -> None:
        for key in self.mongo_cache.keys():
            assert key == self.test_key

    async def test_values(self: Self) -> None:
        for value in self.mongo_cache.values():
            assert value == self.test_value

    async def test_pop(self: Self) -> None:
        item = self.mongo_cache.pop(self.test_key)
        assert item == self.test_value
        with pytest.raises(KeyError):
            self.mongo_cache.pop(self.test_key)
        default = "another value"
        item = self.mongo_cache.pop(self.test_key, default)
        assert item == default

    async def test_update_modified_ts(self: Self) -> None:
        modified_ts_before = next(
            self.mongo_cache._db._get_documents_by_filter(
                spec={"lookup_key": self.test_key}, fields={"_id": False, "modified_ts": True}
            )
        )["modified_ts"]

        # update item
        value = "another value"
        self.mongo_cache[self.test_key] = value
        assert self.mongo_cache.get(self.test_key) == value

        modified_ts_after = next(
            self.mongo_cache._db._get_documents_by_filter(
                spec={"lookup_key": self.test_key}, fields={"_id": False, "modified_ts": True}
            )
        )["modified_ts"]
        assert modified_ts_after > modified_ts_before


class TestTransactionStateDB(IsolatedAsyncioTestCase):
    async def asyncSetUp(self: Self) -> None:
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.db_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        self.transaction_state_db = TransactionStateDB(db_client=self.db_client)

    async def asyncTearDown(self: Self) -> None:
        await self.transaction_state_db._drop_whole_collection()

    async def _save_pending_state(self: Self) -> TestState:
        state = TestState(
            flow_name="TestFlow",
            grant_request=GrantRequest(
                client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
                access_token=AccessTokenRequest(flags=[AccessTokenFlags.BEARER]),
            ),
            flow_state=FlowState.PENDING,
        )
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        return state

    async def test_start_interaction_only_binds_one_browser(self: Self) -> None:
        state = await self._save_pending_state()

        # two browsers hitting the interaction endpoint at the same time must not overwrite each other's binding
        results = await asyncio.gather(
            *[
                self.transaction_state_db.start_interaction(
                    transaction_id=state.transaction_id,
                    interaction_session_id=f"session_{i}",
                    interaction_csrf_token=f"csrf_{i}",
                )
                for i in range(2)
            ]
        )
        assert sorted(results) == [False, True]

        winner = results.index(True)
        stored = await self.transaction_state_db.get_state_by_transaction_id(transaction_id=state.transaction_id)
        assert stored is not None
        assert stored.interaction_session_id == f"session_{winner}"
        assert stored.interaction_csrf_token == f"csrf_{winner}"

    async def test_start_interaction_does_not_extend_the_transaction_lifetime(self: Self) -> None:
        state = await self._save_pending_state()
        stored = await self.transaction_state_db.get_state_by_transaction_id(transaction_id=state.transaction_id)
        assert stored is not None
        expires_at_before = stored.expires_at

        assert (
            await self.transaction_state_db.start_interaction(
                transaction_id=state.transaction_id,
                interaction_session_id="session",
                interaction_csrf_token="csrf",
            )
            is True
        )

        stored = await self.transaction_state_db.get_state_by_transaction_id(transaction_id=state.transaction_id)
        assert stored is not None
        assert stored.expires_at == expires_at_before

    async def test_start_interaction_expired_transaction(self: Self) -> None:
        state = _test_state()
        state.flow_state = FlowState.PENDING
        state.user_code = "abcd1234"
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        # expired between the read and start_interaction, not yet removed by the TTL monitor
        await self._expire(state.transaction_id)
        before = await self._get_doc(state.transaction_id)

        assert not await self.transaction_state_db.start_interaction(
            transaction_id=state.transaction_id, interaction_session_id="session", interaction_csrf_token="csrf"
        )

        assert await self._get_doc(state.transaction_id) == before
        assert before["user_code"] == "abcd1234"

    async def test_start_interaction_not_pending_transaction(self: Self) -> None:
        for flow_state in (FlowState.PROCESSING, FlowState.APPROVED, FlowState.DENIED, FlowState.FINALIZED):
            state = _test_state()
            state.flow_state = flow_state
            state.user_code = f"code{flow_state.value}"
            await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
            before = await self._get_doc(state.transaction_id)

            assert not await self.transaction_state_db.start_interaction(
                transaction_id=state.transaction_id, interaction_session_id="session", interaction_csrf_token="csrf"
            )

            assert await self._get_doc(state.transaction_id) == before

    async def test_start_interaction_makes_the_user_code_single_use(self: Self) -> None:
        state = _test_state()
        state.flow_state = FlowState.PENDING
        state.user_code = "abcd1234"
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        assert await self.transaction_state_db.get_state_by_user_code("abcd1234") is not None

        assert await self.transaction_state_db.start_interaction(
            transaction_id=state.transaction_id, interaction_session_id="session", interaction_csrf_token="csrf"
        )

        assert await self.transaction_state_db.get_state_by_user_code("abcd1234") is None
        stored = await self.transaction_state_db.get_state_by_transaction_id(transaction_id=state.transaction_id)
        assert stored is not None
        assert stored.user_code is None
        assert stored.interaction_session_id == "session"

    async def test_start_interaction_removes_the_user_code_from_the_grant_response(self: Self) -> None:
        state = _test_state()
        state.flow_state = FlowState.PENDING
        state.user_code = "abcd1234"
        state.grant_response.interact = InteractionResponse(
            redirect="https://example.com/redirect",
            user_code="abcd1234",
            user_code_uri=UserCodeURI(code="abcd1234", uri="https://example.com/code"),
        )
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        doc = await self.transaction_state_db.get_document_by_transaction_id(state.transaction_id)
        assert doc is not None
        assert doc["grant_response"]["interact"]["user_code"] == "abcd1234"
        assert doc["grant_response"]["interact"]["user_code_uri"]["code"] == "abcd1234"

        assert await self.transaction_state_db.start_interaction(
            transaction_id=state.transaction_id, interaction_session_id="session", interaction_csrf_token="csrf"
        )

        doc = await self.transaction_state_db.get_document_by_transaction_id(state.transaction_id)
        assert doc is not None
        assert "user_code" not in doc
        assert "user_code" not in doc["grant_response"]["interact"]
        assert "user_code_uri" not in doc["grant_response"]["interact"]
        # the rest of the interaction response is kept
        assert doc["grant_response"]["interact"]["redirect"] == "https://example.com/redirect"

    async def _insert_continuable_state(self: Self, flow_state: FlowState = FlowState.PENDING) -> TestState:
        state = _test_state()
        state.flow_state = flow_state
        state.continue_access_token = "token-1"
        state.interaction_session_id = "session"
        state.grant_response.continue_ = Continue(
            uri="https://example.com/continue", access_token=ContinueAccessToken(value="token-1")
        )
        state.grant_response.interact = InteractionResponse(redirect="https://example.com/redirect")
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        return state

    async def _get_doc(self: Self, transaction_id: str) -> Mapping[str, Any]:
        """the stored document, also when it has expired (the lookups of the store do not return it then)"""
        doc = await self.transaction_state_db._coll.find_one({"transaction_id": transaction_id})
        assert doc is not None
        return doc

    def _assert_about(self: Self, value: datetime, expected: datetime) -> None:
        assert abs(value - expected) < timedelta(seconds=5)

    async def _expire(self: Self, transaction_id: str) -> datetime:
        """
        expire the transaction, as if the TTL monitor has not removed it yet

        The stored expiry stays in the future, so that the TTL monitor can not remove the document during the test,
        and the clock of the store is moved past it until the end of the test. Returns the stored expiry.
        """
        expires_at = (await self._get_doc(transaction_id))["expires_at"]
        patcher = patch("auth_server.db.transaction_state.utc_now", return_value=expires_at + timedelta(seconds=1))
        patcher.start()
        self.addCleanup(patcher.stop)
        return expires_at

    async def test_insert_state(self: Self) -> None:
        state = _test_state()
        # an old expires_at is not added to, the lifetime is counted from now
        state.expires_at = state.expires_at - timedelta(hours=1)
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        self._assert_about(state.expires_at, utc_now() + timedelta(minutes=10))
        doc = await self._get_doc(state.transaction_id)
        assert TestState.from_dict(doc) == state

    async def test_rotate_continue_access_token(self: Self) -> None:
        state = await self._insert_continuable_state()
        before = await self._get_doc(state.transaction_id)
        rotated = await self.transaction_state_db.rotate_continue_access_token(
            transaction_id=state.transaction_id, current="token-1", new="token-2"
        )
        doc = await self._get_doc(state.transaction_id)
        # the stored transaction after the rotation is returned
        assert rotated == {k: v for k, v in doc.items() if k != "_id"}
        assert doc["continue_access_token"] == "token-2"
        assert doc["grant_response"]["continue_"]["access_token"]["value"] == "token-2"
        # nothing else is changed, not the lifetime either
        assert {k: v for k, v in doc.items() if k not in ("continue_access_token", "grant_response")} == {
            k: v for k, v in before.items() if k not in ("continue_access_token", "grant_response")
        }
        # the old token can not be rotated again
        assert (
            await self.transaction_state_db.rotate_continue_access_token(
                transaction_id=state.transaction_id, current="token-1", new="token-3"
            )
            is None
        )
        assert (await self._get_doc(state.transaction_id))["continue_access_token"] == "token-2"

    async def test_rotate_continue_access_token_returns_concurrent_changes(self: Self) -> None:
        state = _test_state()
        state.flow_state = FlowState.PENDING
        state.continue_access_token = "token-1"
        state.user_code = "abcd1234"
        state.grant_response.continue_ = Continue(
            uri="https://example.com/continue", access_token=ContinueAccessToken(value="token-1")
        )
        state.grant_response.interact = InteractionResponse(
            redirect="https://example.com/redirect", user_code="abcd1234"
        )
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        # a browser starts the interaction after the poll loaded the transaction, the user code is removed
        assert await self.transaction_state_db.start_interaction(
            transaction_id=state.transaction_id, interaction_session_id="session", interaction_csrf_token="csrf"
        )
        rotated = await self.transaction_state_db.rotate_continue_access_token(
            transaction_id=state.transaction_id, current="token-1", new="token-2"
        )
        assert rotated is not None
        assert "user_code" not in rotated
        assert "user_code" not in rotated["grant_response"]["interact"]
        assert rotated["grant_response"]["continue_"]["access_token"]["value"] == "token-2"

    async def test_rotate_continue_access_token_of_finalized_transaction(self: Self) -> None:
        state = await self._insert_continuable_state(flow_state=FlowState.FINALIZED)
        assert (
            await self.transaction_state_db.rotate_continue_access_token(
                transaction_id=state.transaction_id, current="token-1", new="token-2"
            )
            is None
        )
        assert (await self._get_doc(state.transaction_id))["continue_access_token"] == "token-1"

    async def test_rotate_continue_access_token_of_denied_transaction(self: Self) -> None:
        state = await self._insert_continuable_state(flow_state=FlowState.DENIED)
        assert (
            await self.transaction_state_db.rotate_continue_access_token(
                transaction_id=state.transaction_id, current="token-1", new="token-2"
            )
            is None
        )
        # the client keeps a working token to remove the transaction
        assert (await self._get_doc(state.transaction_id))["continue_access_token"] == "token-1"

    async def test_rotate_continue_access_token_of_missing_transaction(self: Self) -> None:
        assert (
            await self.transaction_state_db.rotate_continue_access_token(
                transaction_id="missing", current="token-1", new="token-2"
            )
            is None
        )
        assert await self.transaction_state_db.db_count() == 0

    @staticmethod
    def _session_info(user_id: str = "user-id") -> SessionInfo:
        return SessionInfo(
            issuer="https://idp.example.com",
            authn_info=[AuthnInfo(authn_class="https://refeds.org/profile/mfa", authn_instant=_ms(utc_now()))],
            name_id=NameID(format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", id=user_id),
            attributes=SAMLAttributes(eppn=f"{user_id}@example.com"),
        )

    async def test_set_saml_session_info(self: Self) -> None:
        state = await self._insert_continuable_state()
        session_info = self._session_info()
        assert await self.transaction_state_db.set_saml_session_info(
            transaction_id=state.transaction_id, session_info=session_info, expires_in=timedelta(minutes=30)
        )
        doc = await self._get_doc(state.transaction_id)
        # the lifetime is counted from now, not added to the stored one
        self._assert_about(doc["expires_at"], utc_now() + timedelta(minutes=30))
        # stored as the whole state would have stored it
        state.saml_session_info = session_info
        state.expires_at = doc["expires_at"]
        assert TestState.from_dict(doc) == state

    async def test_set_saml_session_info_does_not_shorten_the_lifetime(self: Self) -> None:
        state = await self._insert_continuable_state()
        expires_at = (await self._get_doc(state.transaction_id))["expires_at"]
        assert await self.transaction_state_db.set_saml_session_info(
            transaction_id=state.transaction_id, session_info=self._session_info(), expires_in=timedelta(minutes=1)
        )
        assert (await self._get_doc(state.transaction_id))["expires_at"] == expires_at

    async def test_set_saml_session_info_only_once(self: Self) -> None:
        state = await self._insert_continuable_state()
        assert await self.transaction_state_db.set_saml_session_info(
            transaction_id=state.transaction_id, session_info=self._session_info(), expires_in=timedelta(minutes=10)
        )
        before = await self._get_doc(state.transaction_id)
        assert not await self.transaction_state_db.set_saml_session_info(
            transaction_id=state.transaction_id,
            session_info=self._session_info(user_id="other-user"),
            expires_in=timedelta(minutes=30),
        )
        assert await self._get_doc(state.transaction_id) == before

    async def test_set_saml_session_info_interaction_not_started(self: Self) -> None:
        state = _test_state()
        state.flow_state = FlowState.PENDING
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        assert not await self.transaction_state_db.set_saml_session_info(
            transaction_id=state.transaction_id, session_info=self._session_info(), expires_in=timedelta(minutes=10)
        )
        assert "saml_session_info" not in await self._get_doc(state.transaction_id)

    async def test_set_saml_session_info_wrong_state(self: Self) -> None:
        state = await self._insert_continuable_state(flow_state=FlowState.APPROVED)
        assert not await self.transaction_state_db.set_saml_session_info(
            transaction_id=state.transaction_id, session_info=self._session_info(), expires_in=timedelta(minutes=10)
        )
        assert "saml_session_info" not in await self._get_doc(state.transaction_id)

    async def test_set_saml_session_info_missing_transaction(self: Self) -> None:
        assert not await self.transaction_state_db.set_saml_session_info(
            transaction_id="missing", session_info=self._session_info(), expires_in=timedelta(minutes=10)
        )
        assert await self.transaction_state_db.db_count() == 0

    async def test_set_interaction_result(self: Self) -> None:
        state = await self._insert_continuable_state()
        previous = await self.transaction_state_db.set_interaction_result(
            transaction_id=state.transaction_id,
            interaction_session_id="session",
            flow_state=FlowState.APPROVED,
            expires_in=timedelta(minutes=30),
        )
        assert previous is FlowState.PENDING
        doc = await self._get_doc(state.transaction_id)
        assert doc["flow_state"] == FlowState.APPROVED.value
        # the lifetime is counted from now, not added to the stored one
        self._assert_about(doc["expires_at"], utc_now() + timedelta(minutes=30))
        # the same decision again is accepted, e.g. a double submitted consent form
        assert (
            await self.transaction_state_db.set_interaction_result(
                transaction_id=state.transaction_id,
                interaction_session_id="session",
                flow_state=FlowState.APPROVED,
                expires_in=timedelta(minutes=30),
            )
            is FlowState.APPROVED
        )
        # another decision is not
        assert (
            await self.transaction_state_db.set_interaction_result(
                transaction_id=state.transaction_id,
                interaction_session_id="session",
                flow_state=FlowState.DENIED,
                expires_in=timedelta(minutes=30),
            )
            is None
        )
        assert (await self._get_doc(state.transaction_id))["flow_state"] == FlowState.APPROVED.value

    async def test_set_interaction_result_does_not_shorten_the_lifetime(self: Self) -> None:
        state = await self._insert_continuable_state()
        expires_at = (await self._get_doc(state.transaction_id))["expires_at"]
        assert await self.transaction_state_db.set_interaction_result(
            transaction_id=state.transaction_id,
            interaction_session_id="session",
            flow_state=FlowState.DENIED,
            expires_in=timedelta(minutes=1),
        )
        assert (await self._get_doc(state.transaction_id))["expires_at"] == expires_at

    async def test_set_interaction_result_other_browser(self: Self) -> None:
        state = await self._insert_continuable_state()
        assert (
            await self.transaction_state_db.set_interaction_result(
                transaction_id=state.transaction_id,
                interaction_session_id="other-session",
                flow_state=FlowState.APPROVED,
                expires_in=timedelta(minutes=10),
            )
            is None
        )
        assert (await self._get_doc(state.transaction_id))["flow_state"] == FlowState.PENDING.value

    async def test_set_interaction_result_missing_transaction(self: Self) -> None:
        assert (
            await self.transaction_state_db.set_interaction_result(
                transaction_id="missing",
                interaction_session_id="session",
                flow_state=FlowState.APPROVED,
                expires_in=timedelta(minutes=10),
            )
            is None
        )
        assert await self.transaction_state_db.db_count() == 0

    def _finalized(self: Self, state: TestState) -> TestState:
        """what finalizing does to the state, see CommonFlow.create_auth_token and finalize_transaction"""
        finalized = state.model_copy(deep=True)
        finalized.flow_state = FlowState.FINALIZED
        finalized.flow_step = "finalize_transaction"
        finalized.proof_ok = True
        finalized.token_reference = "token-reference"
        finalized.token_management_access_token = "management-token"
        finalized.grant_response.access_token = AccessTokenResponse(value="access-token", expires_in=3600)
        finalized.grant_response.interact = None
        finalized.grant_response.continue_ = None
        return finalized

    async def test_finalize_state(self: Self) -> None:
        state = await self._insert_continuable_state(flow_state=FlowState.APPROVED)
        stored = TestState.from_dict(await self._get_doc(state.transaction_id))
        finalized = self._finalized(stored)
        assert await self.transaction_state_db.finalize_state(
            state=finalized, continue_access_token="token-1", expires_in=timedelta(hours=1)
        )
        # the lifetime is counted from now, not added to the stored one
        self._assert_about(finalized.expires_at, utc_now() + timedelta(hours=1))
        doc = await self._get_doc(state.transaction_id)
        # the same document as writing the whole state would have stored
        assert {k: v for k, v in doc.items() if k != "_id"} == finalized.to_dict()
        assert "interact" not in doc["grant_response"]
        assert "continue_" not in doc["grant_response"]
        # a transaction is only finalized once
        again = self._finalized(stored)
        again.token_reference = "other-token-reference"
        assert not await self.transaction_state_db.finalize_state(
            state=again, continue_access_token="token-1", expires_in=timedelta(hours=1)
        )
        assert (await self._get_doc(state.transaction_id))["token_reference"] == "token-reference"

    async def test_finalize_state_wrong_precondition(self: Self) -> None:
        for flow_state, continue_access_token in ((FlowState.PENDING, "token-1"), (FlowState.APPROVED, "token-0")):
            state = await self._insert_continuable_state(flow_state=flow_state)
            assert not await self.transaction_state_db.finalize_state(
                state=self._finalized(state), continue_access_token=continue_access_token, expires_in=timedelta(0)
            )
            doc = await self._get_doc(state.transaction_id)
            assert doc["flow_state"] == flow_state.value
            assert "token_reference" not in doc

    async def test_finalize_state_missing_transaction(self: Self) -> None:
        assert not await self.transaction_state_db.finalize_state(
            state=self._finalized(_test_state()), continue_access_token="token-1", expires_in=timedelta(0)
        )
        assert await self.transaction_state_db.db_count() == 0

    async def test_expired_transaction_is_not_updated(self: Self) -> None:
        """Expired transactions that the TTL monitor has not removed yet are neither changed nor extended"""
        for flow_state in (FlowState.PENDING, FlowState.APPROVED):
            state = await self._insert_continuable_state(flow_state=flow_state)
            expired_at = await self._expire(state.transaction_id)
            before = await self._get_doc(state.transaction_id)

            assert (
                await self.transaction_state_db.rotate_continue_access_token(
                    transaction_id=state.transaction_id, current="token-1", new="token-2"
                )
                is None
            )
            assert not await self.transaction_state_db.set_saml_session_info(
                transaction_id=state.transaction_id,
                session_info=self._session_info(),
                expires_in=timedelta(minutes=10),
            )
            assert (
                await self.transaction_state_db.set_interaction_result(
                    transaction_id=state.transaction_id,
                    interaction_session_id="session",
                    flow_state=FlowState.APPROVED,
                    expires_in=timedelta(minutes=10),
                )
                is None
            )
            stored = TestState.from_dict(before)
            assert not await self.transaction_state_db.finalize_state(
                state=self._finalized(stored), continue_access_token="token-1", expires_in=timedelta(hours=1)
            )

            doc = await self._get_doc(state.transaction_id)
            assert doc == before
            assert doc["expires_at"] == expired_at

    async def _insert_referenced_state(self: Self) -> TestState:
        state = _test_state()
        state.flow_state = FlowState.PENDING
        state.user_code = "abcd1234"
        state.interaction_reference = "interaction-ref"
        state.continue_reference = "continue-ref"
        state.continue_access_token = "token-1"
        state.token_reference = "token-ref"
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        return state

    async def _lookups(self: Self, state: TestState) -> dict[str, Any]:
        db = self.transaction_state_db
        return {
            "transaction_id": await db.get_document_by_transaction_id(state.transaction_id),
            "state_by_transaction_id": await db.get_state_by_transaction_id(state.transaction_id),
            "interaction_reference": await db.get_document_by_interaction_reference("interaction-ref"),
            "continue_reference": await db.get_document_by_continue_reference("continue-ref"),
            "token_reference": await db.get_document_by_token_reference("token-ref"),
            "continue_access_token": await db.get_document_by_continue_access_token("token-1"),
            "user_code": await db.get_state_by_user_code("abcd1234"),
        }

    async def test_lookups_find_transaction_that_has_not_expired(self: Self) -> None:
        state = await self._insert_referenced_state()
        for name, found in (await self._lookups(state)).items():
            assert found is not None, name

    async def test_lookups_do_not_return_expired_transaction(self: Self) -> None:
        """Expired transactions that the TTL monitor has not removed yet are answered as not found"""
        state = await self._insert_referenced_state()
        await self._expire(state.transaction_id)
        for name, found in (await self._lookups(state)).items():
            assert found is None, name
        # still stored, left for the TTL monitor
        assert (await self._get_doc(state.transaction_id))["transaction_id"] == state.transaction_id

    async def test_lookup_ignores_expired_duplicate(self: Self) -> None:
        # only transactions that have not expired count when checking for more than one match
        expired = _test_state()
        expired.continue_reference = "dup"
        await self.transaction_state_db.insert_state(state=expired, expires_in=timedelta(minutes=1))
        current = _test_state()
        current.continue_reference = "dup"
        await self.transaction_state_db.insert_state(state=current, expires_in=timedelta(minutes=10))
        with pytest.raises(MultipleDocumentsReturned) as exc_info:
            await self.transaction_state_db.get_document_by_continue_reference("dup")
        # the value can be a live credential, only the attribute is named
        assert "dup" not in str(exc_info.value)
        assert "continue_reference" in str(exc_info.value)
        await self._expire(expired.transaction_id)
        doc = await self.transaction_state_db.get_document_by_continue_reference("dup")
        assert doc is not None
        assert doc["transaction_id"] == current.transaction_id


class TestTransactionStateDBUniqueReferences(IsolatedAsyncioTestCase):
    async def asyncSetUp(self: Self) -> None:
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.db_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        clear_index_states()
        self.transaction_state_db = await TransactionStateDB.init(db_client=self.db_client)

    async def asyncTearDown(self: Self) -> None:
        await self.transaction_state_db._drop_whole_collection()
        self.db_client.close()
        clear_index_states()

    async def _save(self: Self, **references: str) -> TestState:
        state = _test_state()
        for name, value in references.items():
            setattr(state, name, value)
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        return state

    async def test_duplicate_references_are_rejected(self: Self) -> None:
        for attr in ("user_code", "interaction_reference"):
            await self._save(**{attr: f"{attr}-value"})
            with pytest.raises(DuplicateKeyError):
                await self._save(**{attr: f"{attr}-value"})
            assert await self.transaction_state_db.db_count(spec={attr: f"{attr}-value"}) == 1

    async def test_insert_state_does_not_replace_a_stored_transaction(self: Self) -> None:
        state = await self._save()
        state.flow_state = FlowState.APPROVED
        with pytest.raises(DuplicateKeyError):
            await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(0))
        doc = await self.transaction_state_db.get_document_by_transaction_id(state.transaction_id)
        assert doc is not None
        assert doc["flow_state"] == FlowState.PROCESSING.value

    async def test_continue_reference_index_is_not_unique(self: Self) -> None:
        # older versions stored short continue references that may collide, a unique index could not be built
        await self._save(continue_reference="dup")
        await self._save(continue_reference="dup")
        assert await self.transaction_state_db.db_count(spec={"continue_reference": "dup"}) == 2
        assert "continue-reference" in INDEXES
        assert "continue-reference" not in REQUIRED_INDEXES
        current = await self.transaction_state_db._coll.index_information()
        assert "unique" not in current["continue-reference"]
        assert current["continue-reference"]["partialFilterExpression"] == {"continue_reference": {"$type": "string"}}
        # a lookup does not guess between the two
        with pytest.raises(MultipleDocumentsReturned):
            await self.transaction_state_db.get_document_by_continue_reference("dup")

    async def test_documents_without_references_do_not_conflict(self: Self) -> None:
        # the partial indexes only cover string values, missing fields (stored with exclude_none) are not indexed
        for _ in range(3):
            await self._save()
        assert await self.transaction_state_db.db_count() == 3

    async def test_v2_indexes_replace_the_old_ones_on_first_setup(self: Self) -> None:
        await self.transaction_state_db._drop_whole_collection()
        clear_index_states()
        # the old indexes, filtering on a field that does not exist
        coll = self.transaction_state_db._coll
        for name, field in (
            ("unique-interaction-reference", "interaction_reference"),
            ("unique-user-code", "user_code"),
        ):
            await coll.create_index(
                [(field, 1)], name=name, unique=True, partialFilterExpression={"external_id": {"$type": "string"}}
            )

        await TransactionStateDB.init(db_client=self.db_client)

        current = await coll.index_information()
        assert "unique-interaction-reference" not in current
        assert "unique-user-code" not in current
        for name in ("unique-interaction-reference-v2", "unique-user-code-v2"):
            assert name in current
            assert name in REQUIRED_INDEXES
            assert current[name]["unique"] is True
        assert current["unique-user-code-v2"]["partialFilterExpression"] == {"user_code": {"$type": "string"}}
        assert current["unique-interaction-reference-v2"]["partialFilterExpression"] == {
            "interaction_reference": {"$type": "string"}
        }

    async def _drop_unique_indexes(self: Self) -> None:
        """Drop the unique indexes and forget the setup, as if the data was written by an older version"""
        for name in ("unique-user-code-v2", "unique-interaction-reference-v2"):
            await self.transaction_state_db._coll.drop_index(name)
        clear_index_states()

    async def _save_pending(self: Self, **fields: str) -> TestState:
        state = _test_state()
        state.flow_state = FlowState.PENDING
        for name, value in fields.items():
            setattr(state, name, value)
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))
        return state

    async def test_duplicate_references_are_removed_before_the_required_index_is_built(self: Self) -> None:
        # duplicates left by older code would make the build of the required indexes fail, the migration removes them
        await self._drop_unique_indexes()
        dup_user_code = [await self._save_pending(user_code="dup-code") for _ in range(2)]
        dup_reference = [await self._save_pending(interaction_reference="dup-ref") for _ in range(3)]
        unique = await self._save_pending(user_code="unique-code", interaction_reference="unique-ref")

        with self.assertLogs("auth_server.db.transaction_state", level="WARNING") as logs:
            await TransactionStateDB.init(db_client=self.db_client)

        state = get_index_state(self.transaction_state_db, INDEXES)
        assert state.indexed is True
        assert state.last_good is True
        current = await self.transaction_state_db._coll.index_information()
        assert "unique-user-code-v2" in current
        assert "unique-interaction-reference-v2" in current
        assert await self.transaction_state_db.db_count(spec={"user_code": "dup-code"}) == 0
        assert await self.transaction_state_db.db_count(spec={"interaction_reference": "dup-ref"}) == 0
        # the transactions themselves are kept
        for kept in [*dup_user_code, *dup_reference, unique]:
            assert await self.transaction_state_db.get_document_by_transaction_id(kept.transaction_id) is not None
        stored = await self.transaction_state_db.get_document_by_transaction_id(unique.transaction_id)
        assert stored is not None
        assert stored["user_code"] == "unique-code"
        assert stored["interaction_reference"] == "unique-ref"
        # counts only, never the values
        output = "\n".join(logs.output)
        assert "removed user_code from 2 transactions sharing 1 duplicated values" in output
        assert "removed interaction_reference from 3 transactions sharing 1 duplicated values" in output
        assert "dup-code" not in output
        assert "dup-ref" not in output

    async def test_user_code_is_removed_from_started_and_finished_transactions(self: Self) -> None:
        await self._drop_unique_indexes()
        unstarted = await self._save_pending(user_code="code-unstarted")
        started = await self._save_pending(user_code="code-started", interaction_session_id="session")
        finalized = _test_state()
        finalized.flow_state = FlowState.FINALIZED
        finalized.user_code = "code-finalized"
        await self.transaction_state_db.insert_state(state=finalized, expires_in=timedelta(minutes=10))

        with self.assertLogs("auth_server.db.transaction_state", level="WARNING") as logs:
            await TransactionStateDB.init(db_client=self.db_client)

        for done in (started, finalized):
            doc = await self.transaction_state_db.get_document_by_transaction_id(done.transaction_id)
            assert doc is not None
            assert "user_code" not in doc
        doc = await self.transaction_state_db.get_document_by_transaction_id(unstarted.transaction_id)
        assert doc is not None
        assert doc["user_code"] == "code-unstarted"
        output = "\n".join(logs.output)
        assert "removed the user code from 2 started or finished transactions" in output
        assert "code-started" not in output
        assert "code-finalized" not in output

    async def _save_with_user_code_in_grant_response(self: Self, state: TestState, user_code: str) -> None:
        state.user_code = user_code
        state.grant_response.interact = InteractionResponse(
            redirect="https://example.com/redirect",
            user_code=user_code,
            user_code_uri=UserCodeURI(code=user_code, uri="https://example.com/code"),
        )
        await self.transaction_state_db.insert_state(state=state, expires_in=timedelta(minutes=10))

    def _assert_user_code_removed(self: Self, doc: Mapping[str, Any] | None) -> None:
        assert doc is not None
        assert "user_code" not in doc
        assert "user_code" not in doc["grant_response"]["interact"]
        assert "user_code_uri" not in doc["grant_response"]["interact"]
        # the rest of the interaction response is kept
        assert doc["grant_response"]["interact"]["redirect"] == "https://example.com/redirect"

    async def test_migration_removes_the_user_code_from_the_grant_response(self: Self) -> None:
        await self._drop_unique_indexes()
        finalized = _test_state()
        finalized.flow_state = FlowState.FINALIZED
        await self._save_with_user_code_in_grant_response(finalized, "code-finalized")
        duplicates = []
        for _ in range(2):
            state = _test_state()
            state.flow_state = FlowState.PENDING
            await self._save_with_user_code_in_grant_response(state, "dup-code")
            duplicates.append(state)
        unstarted = _test_state()
        unstarted.flow_state = FlowState.PENDING
        await self._save_with_user_code_in_grant_response(unstarted, "code-unstarted")

        with self.assertLogs("auth_server.db.transaction_state", level="WARNING"):
            await TransactionStateDB.init(db_client=self.db_client)

        for removed in (finalized, *duplicates):
            self._assert_user_code_removed(
                await self.transaction_state_db.get_document_by_transaction_id(removed.transaction_id)
            )
        doc = await self.transaction_state_db.get_document_by_transaction_id(unstarted.transaction_id)
        assert doc is not None
        assert doc["user_code"] == "code-unstarted"
        assert doc["grant_response"]["interact"]["user_code"] == "code-unstarted"
        assert doc["grant_response"]["interact"]["user_code_uri"]["code"] == "code-unstarted"

    async def test_migration_only_matches_string_user_codes(self: Self) -> None:
        # the migration filters on $type string, like the partial filter of the user code index
        await self._drop_unique_indexes()
        coll = self.transaction_state_db._coll
        expires_at = utc_now() + timedelta(minutes=10)
        await coll.insert_one(
            {
                "transaction_id": "string-code",
                "flow_state": "finalized",
                "user_code": "old-code",
                "expires_at": expires_at,
            }
        )
        await coll.insert_one(
            {"transaction_id": "null-code", "flow_state": "finalized", "user_code": None, "expires_at": expires_at}
        )

        with self.assertLogs("auth_server.db.transaction_state", level="WARNING") as logs:
            await TransactionStateDB.init(db_client=self.db_client)

        doc = await self.transaction_state_db.get_document_by_transaction_id("string-code")
        assert doc is not None
        assert "user_code" not in doc
        # not indexed and not usable as a user code, left as is
        doc = await self.transaction_state_db.get_document_by_transaction_id("null-code")
        assert doc is not None
        assert doc["user_code"] is None
        assert "removed the user code from 1 started or finished transactions" in "\n".join(logs.output)

    async def test_migration_runs_on_recheck_and_is_idempotent(self: Self) -> None:
        state = get_index_state(self.transaction_state_db, INDEXES)
        # an old instance drops the unique index (unknown to it) and writes documents without it
        await self.transaction_state_db._coll.drop_index("unique-user-code-v2")
        expires_at = utc_now() + timedelta(minutes=10)
        await self.transaction_state_db._coll.insert_many(
            [
                {"transaction_id": "old", "flow_state": "finalized", "user_code": "old-code", "expires_at": expires_at},
                {"transaction_id": "dup-1", "flow_state": "pending", "user_code": "dup-code", "expires_at": expires_at},
                {"transaction_id": "dup-2", "flow_state": "pending", "user_code": "dup-code", "expires_at": expires_at},
            ]
        )
        with _frozen_time(state.next_setup_at + 1):
            await TransactionStateDB.init(db_client=self.db_client)
        for transaction_id in ("old", "dup-1", "dup-2"):
            doc = await self.transaction_state_db.get_document_by_transaction_id(transaction_id)
            assert doc is not None
            assert "user_code" not in doc
        assert "unique-user-code-v2" in await self.transaction_state_db._coll.index_information()
        # nothing left to migrate, nothing logged
        clear_index_states()
        with self.assertNoLogs("auth_server.db.transaction_state", level="WARNING"):
            await TransactionStateDB.init(db_client=self.db_client)

    async def test_migration_skipped_while_unique_indexes_exist(self: Self) -> None:
        state = get_index_state(self.transaction_state_db, INDEXES)
        with (
            patch.object(TransactionStateDB, "_remove_used_user_codes") as mock_used,
            patch.object(TransactionStateDB, "_remove_duplicates") as mock_duplicates,
            _frozen_time(state.next_setup_at + 1),
        ):
            await TransactionStateDB.init(db_client=self.db_client)
        mock_used.assert_not_called()
        mock_duplicates.assert_not_called()

    async def test_failing_migration_with_missing_index_fails_closed(self: Self) -> None:
        state = get_index_state(self.transaction_state_db, INDEXES)
        assert state.last_good
        # an old instance dropped the index, and the migration that has to run before it is rebuilt fails
        await self.transaction_state_db._coll.drop_index("unique-user-code-v2")
        with (
            patch.object(
                TransactionStateDB, "_remove_duplicates", side_effect=OperationFailure("not authorized", code=13)
            ),
            _frozen_time(state.next_setup_at + 1),
            pytest.raises(OperationFailure),
        ):
            await TransactionStateDB.init(db_client=self.db_client)
        assert not state.last_good
        assert "unique-user-code-v2" in state.required_failed
        # during the back-off the store is refused
        with _frozen_time(state.next_setup_at - 1), pytest.raises(RuntimeError):
            await TransactionStateDB.init(db_client=self.db_client)

    async def test_code_shared_by_started_and_pending_transaction_is_removed_from_both(self: Self) -> None:
        state = get_index_state(self.transaction_state_db, INDEXES)
        await self.transaction_state_db._coll.drop_index("unique-user-code-v2")
        expires_at = utc_now() + timedelta(minutes=10)
        await self.transaction_state_db._coll.insert_many(
            [
                {
                    "transaction_id": "started",
                    "flow_state": "finalized",
                    "user_code": "shared",
                    "expires_at": expires_at,
                },
                {"transaction_id": "pending", "flow_state": "pending", "user_code": "shared", "expires_at": expires_at},
            ]
        )
        with _frozen_time(state.next_setup_at + 1):
            await TransactionStateDB.init(db_client=self.db_client)
        # the old code must not open the other transaction
        assert await self.transaction_state_db.get_state_by_user_code("shared") is None
        for transaction_id in ("started", "pending"):
            doc = await self.transaction_state_db.get_document_by_transaction_id(transaction_id)
            assert doc is not None
            assert "user_code" not in doc

    async def test_migration_only_for_the_missing_index(self: Self) -> None:
        state = get_index_state(self.transaction_state_db, INDEXES)
        await self.transaction_state_db._coll.drop_index("unique-interaction-reference-v2")
        with (
            patch.object(TransactionStateDB, "_remove_used_user_codes") as mock_used,
            patch.object(TransactionStateDB, "_remove_duplicates") as mock_duplicates,
            _frozen_time(state.next_setup_at + 1),
        ):
            await TransactionStateDB.init(db_client=self.db_client)
        mock_used.assert_not_called()
        mock_duplicates.assert_called_once_with("interaction_reference")


class TestTransactionStateDBIndexSetup(IsolatedAsyncioTestCase):
    async def asyncSetUp(self: Self) -> None:
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.db_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        self.other_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        clear_index_states()

    async def asyncTearDown(self: Self) -> None:
        await TransactionStateDB(db_client=self.db_client)._drop_whole_collection()
        self.db_client.close()
        self.other_client.close()
        clear_index_states()

    def _state(self: Self) -> IndexState:
        return get_index_state(TransactionStateDB(db_client=self.db_client), INDEXES)

    async def test_setup_indexes_runs_once_per_client(self: Self) -> None:
        original = BaseDB.setup_indexes
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            for _ in range(3):
                await TransactionStateDB.init(db_client=self.db_client)
            assert mock_setup.call_count == 1
            # a new client gets its own setup
            await TransactionStateDB.init(db_client=self.other_client)
            await TransactionStateDB.init(db_client=self.other_client)
            assert mock_setup.call_count == 2

    async def test_get_transaction_state_db_runs_setup_once(self: Self) -> None:
        original = BaseDB.setup_indexes
        with (
            patch("auth_server.db.transaction_state.get_motor_client", AsyncMock(return_value=self.db_client)),
            patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup,
        ):
            for _ in range(3):
                assert await get_transaction_state_db() is not None
            assert mock_setup.call_count == 1

    async def test_required_index_failure_raises(self: Self) -> None:
        with (
            patch(
                "motor.motor_asyncio.AsyncIOMotorCollection.create_index",
                AsyncMock(side_effect=OperationFailure("index build failed")),
            ),
            pytest.raises(RuntimeError, match="auto-discard") as exc_info,
        ):
            await TransactionStateDB.init(db_client=self.db_client)
        for name in REQUIRED_INDEXES:
            assert name in str(exc_info.value)
        assert INDEXES["auto-discard"]["key"] == [("expires_at", 1)]  # constant not mutated
        state = self._state()
        assert state.indexed is False
        assert state.required_failed == REQUIRED_INDEXES

    async def test_required_index_failure_is_retried_after_backoff(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            with (
                _frozen_time(now),
                patch(
                    "motor.motor_asyncio.AsyncIOMotorCollection.create_index",
                    AsyncMock(side_effect=OperationFailure("index build failed")),
                ),
                pytest.raises(RuntimeError),
            ):
                await TransactionStateDB.init(db_client=self.db_client)
            assert mock_setup.call_count == 1
            assert self._state().indexed is False
            # a required failure is retried after the short error back-off, not INDEX_RETRY_INTERVAL
            assert self._state().next_setup_at == now + INDEX_ERROR_RETRY_INTERVAL
            # within the back-off no new attempt is made, and no usable db is returned
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL - 1), pytest.raises(RuntimeError):
                await TransactionStateDB.init(db_client=self.db_client)
            assert mock_setup.call_count == 1
            assert self._state().indexed is False
            # after the back-off it retries and, as create_index now works, becomes indexed
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL):
                db = await TransactionStateDB.init(db_client=self.db_client)
                assert mock_setup.call_count == 2
                state = self._state()
                assert state.indexed is True
                assert state.required_failed == frozenset()
                await TransactionStateDB.init(db_client=self.db_client)
                assert mock_setup.call_count == 2
        # requests work again
        test_state = _test_state()
        await db.insert_state(state=test_state, expires_in=timedelta(minutes=10))
        assert await db.get_state_by_transaction_id(transaction_id=test_state.transaction_id) is not None

    async def test_optional_index_failure_does_not_break_init(self: Self) -> None:
        original = BaseDB.setup_indexes
        # a failed drop of a stale index is not required either
        optional_failures = {"token-reference", "continue-access-token", "stale-index"}

        async def optional_fails(
            self_: BaseDB, indexes: dict[str, Any], drop_unknown: bool = True, drop: Collection[str] | None = None
        ) -> set[str]:
            return await original(self_, indexes, drop_unknown, drop) | optional_failures

        now = time.monotonic()
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=optional_fails) as mock_setup:
            with _frozen_time(now):
                db = await TransactionStateDB.init(db_client=self.db_client)
            state = self._state()
            assert state.indexed is False
            assert state.required_failed == frozenset()
            # optional failures keep the long back-off
            assert state.next_setup_at == now + INDEX_RETRY_INTERVAL
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL + 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 1
            # within the back-off the db is returned without a new attempt
            with _frozen_time(now + INDEX_RETRY_INTERVAL - 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 1
            # after the back-off it is retried
            with _frozen_time(now + INDEX_RETRY_INTERVAL + 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 2
        test_state = _test_state()
        await db.insert_state(state=test_state, expires_in=timedelta(minutes=10))
        assert await db.get_state_by_transaction_id(transaction_id=test_state.transaction_id) is not None

    async def test_setup_exception_backs_off(self: Self) -> None:
        original = BaseDB.setup_indexes
        calls = 0

        async def flaky(
            self_: BaseDB, indexes: dict[str, Any], drop_unknown: bool = True, drop: Collection[str] | None = None
        ) -> set[str]:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise ServerSelectionTimeoutError("mongo down")
            return await original(self_, indexes, drop_unknown, drop)

        now = time.monotonic()
        with patch.object(BaseDB, "setup_indexes", flaky):
            with _frozen_time(now), pytest.raises(ServerSelectionTimeoutError):
                await TransactionStateDB.init(db_client=self.db_client)
            assert calls == 1
            # within the error back-off MongoUnavailable is raised without touching mongo
            with (
                _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL - 1),
                pytest.raises(MongoUnavailable, match="transaction_states.*mongo down") as exc_info,
            ):
                await TransactionStateDB.init(db_client=self.db_client)
            assert isinstance(exc_info.value, AutoReconnect)  # mapped to 503 like other connectivity errors
            assert calls == 1
            # after the error back-off it is retried, and then not again until the recheck
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL + 1):
                await TransactionStateDB.init(db_client=self.db_client)
                await TransactionStateDB.init(db_client=self.db_client)
            assert calls == 2
        state = self._state()
        assert state.indexed is True
        assert state.error is None

    async def test_setup_exception_fails_lock_waiters_without_retry(self: Self) -> None:
        calls = 0

        async def slow_failure(
            self_: BaseDB, indexes: dict[str, Any], drop_unknown: bool = True, drop: Collection[str] | None = None
        ) -> set[str]:
            nonlocal calls
            calls += 1
            await asyncio.sleep(0.1)
            raise ServerSelectionTimeoutError("mongo down")

        with patch.object(BaseDB, "setup_indexes", slow_failure):
            results = await asyncio.gather(
                *[TransactionStateDB.init(db_client=self.db_client) for _ in range(5)], return_exceptions=True
            )
        assert calls == 1
        # the request running the setup gets the original error, the waiters get MongoUnavailable
        assert type(results[0]) is ServerSelectionTimeoutError
        assert all(type(result) is MongoUnavailable for result in results[1:])

    async def test_required_failure_fails_lock_waiters_without_retry(self: Self) -> None:
        calls = 0

        async def slow_failure(
            self_: BaseDB, indexes: dict[str, Any], drop_unknown: bool = True, drop: Collection[str] | None = None
        ) -> set[str]:
            nonlocal calls
            calls += 1
            await asyncio.sleep(0.1)
            return {"unique-transaction-id"}

        with patch.object(BaseDB, "setup_indexes", slow_failure):
            results = await asyncio.gather(
                *[TransactionStateDB.init(db_client=self.db_client) for _ in range(5)], return_exceptions=True
            )
        assert calls == 1
        assert all(isinstance(result, RuntimeError) for result in results)

    def test_recheck_interval(self: Self) -> None:
        # short, so that required indexes dropped by an old instance during a rolling deploy are recreated quickly
        assert INDEX_RECHECK_INTERVAL == 60.0

    async def test_recheck_recreates_dropped_index(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        db = TransactionStateDB(db_client=self.db_client)
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            with _frozen_time(now):
                await TransactionStateDB.init(db_client=self.db_client)
            assert mock_setup.call_count == 1
            await db._coll.drop_index("token-reference")
            with _frozen_time(now + INDEX_RECHECK_INTERVAL - 1):
                await TransactionStateDB.init(db_client=self.db_client)
            assert mock_setup.call_count == 1
            assert "token-reference" not in await db._coll.index_information()
            # after the recheck interval the setup runs again and recreates the dropped index
            with _frozen_time(now + INDEX_RECHECK_INTERVAL + 1):
                await TransactionStateDB.init(db_client=self.db_client)
            assert mock_setup.call_count == 2
            assert "token-reference" in await db._coll.index_information()

    async def test_first_setup_drops_unknown_index(self: Self) -> None:
        db = TransactionStateDB(db_client=self.db_client)
        await db._coll.create_index([("flow_name", 1)], name="unknown")
        await TransactionStateDB.init(db_client=self.db_client)
        assert "unknown" not in await db._coll.index_information()

    async def test_recheck_does_not_drop_unknown_index(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        db = TransactionStateDB(db_client=self.db_client)
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            with _frozen_time(now):
                await TransactionStateDB.init(db_client=self.db_client)
            # e.g. an index of another instance during a rolling deploy
            await db._coll.create_index([("flow_name", 1)], name="unknown")
            await db._coll.drop_index("token-reference")
            with _frozen_time(now + INDEX_RECHECK_INTERVAL + 1):
                await TransactionStateDB.init(db_client=self.db_client)
            assert mock_setup.call_count == 2
            assert mock_setup.call_args_list[0].kwargs["drop_unknown"] is True
            assert mock_setup.call_args_list[1].kwargs["drop_unknown"] is False
        current = await db._coll.index_information()
        assert "unknown" in current
        # missing indexes are still created
        assert "token-reference" in current

    async def test_failed_first_setup_retry_still_drops_unknown_index(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            mock_setup.side_effect = ServerSelectionTimeoutError("mongo down")
            with _frozen_time(now), pytest.raises(ServerSelectionTimeoutError):
                await TransactionStateDB.init(db_client=self.db_client)
            mock_setup.side_effect = original
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL + 1):
                await TransactionStateDB.init(db_client=self.db_client)
            assert [call.kwargs["drop_unknown"] for call in mock_setup.call_args_list] == [True, True]

    async def _setup_with_failed_stale_drop(self: Self, now: float) -> TransactionStateDB:
        """Run the first setup with a stale index whose drop fails, and check that the store is served"""
        db = TransactionStateDB(db_client=self.db_client)
        await db._coll.create_index([("flow_name", 1)], name="stale")
        with (
            _frozen_time(now),
            patch(
                "motor.motor_asyncio.AsyncIOMotorCollection.drop_index",
                AsyncMock(side_effect=OperationFailure("not authorized", code=13)),
            ),
        ):
            assert await TransactionStateDB.init(db_client=self.db_client) is not None
        state = self._state()
        assert state.last_good is True
        assert state.drops_done is True
        assert state.pending_drops == frozenset({"stale"})
        assert state.next_setup_at == now + INDEX_RETRY_INTERVAL
        assert "stale" in await db._coll.index_information()
        return db

    async def test_failed_stale_drop_is_retried(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        db = await self._setup_with_failed_stale_drop(now)
        # e.g. an index of another instance during a rolling deploy, created after the first setup
        await db._coll.create_index([("grant_request.client.key", 1)], name="unrelated")
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            with _frozen_time(now + INDEX_RETRY_INTERVAL - 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 0
            retry_at = now + INDEX_RETRY_INTERVAL + 1
            with _frozen_time(retry_at):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 1
            # only the failed drop is retried, unknown indexes are not dropped
            assert mock_setup.call_args.kwargs["drop_unknown"] is False
            assert mock_setup.call_args.kwargs["drop"] == frozenset({"stale"})
        current = await db._coll.index_information()
        assert "stale" not in current
        assert "unrelated" in current
        state = self._state()
        assert state.pending_drops == frozenset()
        assert state.indexed is True
        assert state.next_setup_at == retry_at + INDEX_RECHECK_INTERVAL

    async def test_failed_stale_drop_retry_index_not_found_is_dropped(self: Self) -> None:
        now = time.monotonic()
        await self._setup_with_failed_stale_drop(now)
        # e.g. another instance dropped it between index_information and drop_index
        with (
            _frozen_time(now + INDEX_RETRY_INTERVAL + 1),
            patch(
                "motor.motor_asyncio.AsyncIOMotorCollection.drop_index",
                AsyncMock(side_effect=OperationFailure("index not found", code=INDEX_NOT_FOUND_ERROR_CODE)),
            ) as mock_drop,
        ):
            assert await TransactionStateDB.init(db_client=self.db_client) is not None
        assert mock_drop.call_count == 1
        state = self._state()
        assert state.pending_drops == frozenset()
        assert state.indexed is True

    async def test_failed_stale_drop_retry_failing_again_stays_pending(self: Self) -> None:
        now = time.monotonic()
        await self._setup_with_failed_stale_drop(now)
        retry_at = now + INDEX_RETRY_INTERVAL + 1
        with (
            _frozen_time(retry_at),
            patch(
                "motor.motor_asyncio.AsyncIOMotorCollection.drop_index",
                AsyncMock(side_effect=OperationFailure("not authorized", code=13)),
            ),
        ):
            assert await TransactionStateDB.init(db_client=self.db_client) is not None
        state = self._state()
        assert state.pending_drops == frozenset({"stale"})
        assert state.next_setup_at == retry_at + INDEX_RETRY_INTERVAL

    async def test_drop_exception_in_first_setup_drops_unknown_on_retry(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        db = TransactionStateDB(db_client=self.db_client)
        await db._coll.create_index([("flow_name", 1)], name="stale")
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            with (
                _frozen_time(now),
                patch(
                    "motor.motor_asyncio.AsyncIOMotorCollection.drop_index",
                    AsyncMock(side_effect=AutoReconnect("connection reset")),
                ),
                pytest.raises(AutoReconnect),
            ):
                await TransactionStateDB.init(db_client=self.db_client)
            assert self._state().drops_done is False
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL + 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert [call.kwargs["drop_unknown"] for call in mock_setup.call_args_list] == [True, True]
        assert "stale" not in await db._coll.index_information()
        state = self._state()
        assert state.drops_done is True
        assert state.pending_drops == frozenset()

    async def test_create_exception_after_drops_does_not_drop_unknown_on_retry(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        db = TransactionStateDB(db_client=self.db_client)
        await db._coll.create_index([("flow_name", 1)], name="stale")
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            with (
                _frozen_time(now),
                patch(
                    "motor.motor_asyncio.AsyncIOMotorCollection.create_index",
                    AsyncMock(side_effect=AutoReconnect("connection reset")),
                ),
                pytest.raises(AutoReconnect),
            ):
                await TransactionStateDB.init(db_client=self.db_client)
            # the drop loop completed before the create raised
            assert "stale" not in await db._coll.index_information()
            state = self._state()
            assert state.drops_done is True
            assert state.pending_drops == frozenset()
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL + 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert [call.kwargs["drop_unknown"] for call in mock_setup.call_args_list] == [True, False]

    async def test_non_connectivity_setup_error_replays_as_runtime_error(self: Self) -> None:
        for error in (OperationFailure("not authorized", code=13), KeyError("key")):
            clear_index_states()
            now = time.monotonic()
            with patch(
                "motor.motor_asyncio.AsyncIOMotorCollection.index_information", AsyncMock(side_effect=error)
            ) as mock_info:
                with _frozen_time(now), pytest.raises(type(error)):
                    await TransactionStateDB.init(db_client=self.db_client)
                assert self._state().error_is_connectivity is False
                # within the error back-off it is replayed as RuntimeError, not as a connectivity error
                with (
                    _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL - 1),
                    pytest.raises(RuntimeError, match="index setup for transaction_states failed") as exc_info,
                ):
                    await TransactionStateDB.init(db_client=self.db_client)
                assert not isinstance(exc_info.value, AutoReconnect)
                assert mock_info.call_count == 1

    async def test_connectivity_setup_error_replays_as_mongo_unavailable(self: Self) -> None:
        now = time.monotonic()
        with patch(
            "motor.motor_asyncio.AsyncIOMotorCollection.index_information",
            AsyncMock(side_effect=AutoReconnect("connection reset")),
        ):
            with _frozen_time(now), pytest.raises(AutoReconnect):
                await TransactionStateDB.init(db_client=self.db_client)
            assert self._state().error_is_connectivity is True
            with (
                _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL - 1),
                pytest.raises(MongoUnavailable, match="connection reset"),
            ):
                await TransactionStateDB.init(db_client=self.db_client)

    async def test_required_indexes_derived_from_indexes(self: Self) -> None:
        assert REQUIRED_INDEXES == frozenset(
            {
                "auto-discard",
                "unique-transaction-id",
                "unique-interaction-reference-v2",
                "unique-user-code-v2",
            }
        )
        assert REQUIRED_INDEXES <= set(INDEXES)

    async def test_failed_recheck_raises(self: Self) -> None:
        now = time.monotonic()
        with _frozen_time(now):
            await TransactionStateDB.init(db_client=self.db_client)
        with (
            _frozen_time(now + INDEX_RECHECK_INTERVAL + 1),
            patch.object(BaseDB, "setup_indexes", AsyncMock(return_value={"auto-discard"})),
            pytest.raises(RuntimeError, match="auto-discard"),
        ):
            await TransactionStateDB.init(db_client=self.db_client)
        assert self._state().indexed is False

    async def test_required_failure_from_setup_exception_retries_after_error_interval(self: Self) -> None:
        # an IndexSetupError with a required index in failed, e.g. a replica set step-down during the create
        error = IndexSetupError("creating index auto-discard failed", failed={"auto-discard"}, drops_completed=True)
        error.__cause__ = OperationFailure("not primary")
        now = time.monotonic()
        mock_setup = AsyncMock(side_effect=error)
        with patch.object(BaseDB, "setup_indexes", mock_setup):
            with _frozen_time(now), pytest.raises(OperationFailure):
                await TransactionStateDB.init(db_client=self.db_client)
            assert self._state().required_failed == frozenset({"auto-discard"})
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL - 1), pytest.raises(RuntimeError, match="auto-discard"):
                await TransactionStateDB.init(db_client=self.db_client)
            assert mock_setup.call_count == 1
            mock_setup.side_effect = None
            mock_setup.return_value = set()
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 2
        assert self._state().last_good is True

    async def test_recheck_exception_keeps_good_store(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            with _frozen_time(now):
                await TransactionStateDB.init(db_client=self.db_client)
            assert mock_setup.call_count == 1
            recheck_at = now + INDEX_RECHECK_INTERVAL + 1
            mock_setup.side_effect = ServerSelectionTimeoutError("mongo down")
            # the request running the recheck is served
            with _frozen_time(recheck_at):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 2
            state = self._state()
            assert state.last_good is True
            assert state.error is None
            # so are the requests during the error back-off, without a new attempt
            with _frozen_time(recheck_at + INDEX_ERROR_RETRY_INTERVAL - 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 2
            # after the error back-off the recheck is retried
            mock_setup.side_effect = original
            with _frozen_time(recheck_at + INDEX_ERROR_RETRY_INTERVAL + 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 3
            assert self._state().indexed is True

    async def test_recheck_optional_failure_keeps_good_store(self: Self) -> None:
        now = time.monotonic()
        with _frozen_time(now):
            await TransactionStateDB.init(db_client=self.db_client)
        recheck_at = now + INDEX_RECHECK_INTERVAL + 1
        mock_setup = AsyncMock(return_value={"token-reference"})
        with patch.object(BaseDB, "setup_indexes", mock_setup):
            with _frozen_time(recheck_at):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            with _frozen_time(recheck_at + INDEX_RETRY_INTERVAL - 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 1
            with _frozen_time(recheck_at + INDEX_RETRY_INTERVAL + 1):
                assert await TransactionStateDB.init(db_client=self.db_client) is not None
            assert mock_setup.call_count == 2
        state = self._state()
        assert state.last_good is True
        assert state.indexed is False

    async def _recheck_with_create_errors(
        self: Self, now: float, errors: dict[str, Exception]
    ) -> tuple[float, AsyncMock, Exception | None]:
        """
        Set up the indexes, drop the indexes in errors and run a recheck where creating them raises those errors.

        :return: the recheck time, the create_index mock and the exception raised by the recheck, if any
        """
        db = TransactionStateDB(db_client=self.db_client)
        with _frozen_time(now):
            await TransactionStateDB.init(db_client=self.db_client)
        for name in errors:
            await db._coll.drop_index(name)
        recheck_at = now + INDEX_RECHECK_INTERVAL + 1

        async def create_index(key: list[tuple[str, int]], name: str, **kwargs: Any) -> str:
            raise errors[name]

        mock_create = AsyncMock(side_effect=create_index)
        raised: Exception | None = None
        with _frozen_time(recheck_at), patch("motor.motor_asyncio.AsyncIOMotorCollection.create_index", mock_create):
            try:
                await TransactionStateDB.init(db_client=self.db_client)
            except Exception as e:
                raised = e
        return recheck_at, mock_create, raised

    async def test_recheck_required_failure_then_exception_fails_closed(self: Self) -> None:
        now = time.monotonic()
        errors: dict[str, Exception] = {
            "auto-discard": OperationFailure("index build failed"),
            "token-reference": AutoReconnect("connection reset"),
        }
        recheck_at, mock_create, raised = await self._recheck_with_create_errors(now, errors)
        # the caller gets the original connectivity error, so it is still mapped to 503
        assert type(raised) is AutoReconnect
        assert mock_create.call_count == 2
        state = self._state()
        assert state.last_good is False
        assert state.indexed is False
        assert state.required_failed == frozenset({"auto-discard"})
        assert state.error_is_connectivity is True
        # within the error back-off callers fail without touching mongo
        with (
            _frozen_time(recheck_at + INDEX_ERROR_RETRY_INTERVAL - 1),
            pytest.raises(MongoUnavailable, match="auto-discard"),
        ):
            await TransactionStateDB.init(db_client=self.db_client)
        assert mock_create.call_count == 2
        # after the back-off the recheck is retried and the store is good again
        with _frozen_time(recheck_at + INDEX_ERROR_RETRY_INTERVAL + 1):
            assert await TransactionStateDB.init(db_client=self.db_client) is not None
        state = self._state()
        assert state.last_good is True
        assert state.indexed is True
        assert state.error is None
        assert state.required_failed == frozenset()

    async def test_recheck_optional_failure_then_exception_keeps_good_store(self: Self) -> None:
        now = time.monotonic()
        errors: dict[str, Exception] = {
            "token-reference": OperationFailure("index build failed"),
            "continue-access-token": AutoReconnect("connection reset"),
        }
        recheck_at, mock_create, raised = await self._recheck_with_create_errors(now, errors)
        assert raised is None
        assert mock_create.call_count == 2
        state = self._state()
        assert state.last_good is True
        assert state.indexed is False
        assert state.error is None
        with _frozen_time(recheck_at + INDEX_ERROR_RETRY_INTERVAL - 1):
            assert await TransactionStateDB.init(db_client=self.db_client) is not None
        assert mock_create.call_count == 2

    async def test_recheck_exception_with_required_index_missing_fails_closed(self: Self) -> None:
        now = time.monotonic()
        # creating auto-discard raises, unique-transaction-id is never reached and stays missing
        errors: dict[str, Exception] = {
            "auto-discard": AutoReconnect("connection reset"),
            "unique-transaction-id": OperationFailure("not reached"),
        }
        recheck_at, mock_create, raised = await self._recheck_with_create_errors(now, errors)
        assert type(raised) is AutoReconnect
        assert mock_create.call_count == 1
        state = self._state()
        assert state.last_good is False
        assert state.required_failed == frozenset({"auto-discard", "unique-transaction-id"})
        with (
            _frozen_time(recheck_at + INDEX_ERROR_RETRY_INTERVAL - 1),
            pytest.raises(MongoUnavailable, match="unique-transaction-id"),
        ):
            await TransactionStateDB.init(db_client=self.db_client)

    async def test_recheck_non_connectivity_exception_with_required_failure_raises_runtime_error(
        self: Self,
    ) -> None:
        now = time.monotonic()
        errors: dict[str, Exception] = {"auto-discard": KeyError("boom")}
        recheck_at, _, raised = await self._recheck_with_create_errors(now, errors)
        assert type(raised) is KeyError
        assert self._state().error_is_connectivity is False
        with (
            _frozen_time(recheck_at + INDEX_ERROR_RETRY_INTERVAL - 1),
            pytest.raises(RuntimeError, match="auto-discard") as exc_info,
        ):
            await TransactionStateDB.init(db_client=self.db_client)
        assert not isinstance(exc_info.value, AutoReconnect)

    async def test_slow_recheck_does_not_block_callers(self: Self) -> None:
        now = time.monotonic()
        with _frozen_time(now):
            await TransactionStateDB.init(db_client=self.db_client)
        release = asyncio.Event()
        started = asyncio.Event()
        calls = 0

        async def slow_recheck(
            self_: BaseDB, indexes: dict[str, Any], drop_unknown: bool = True, drop: Collection[str] | None = None
        ) -> set[str]:
            nonlocal calls
            calls += 1
            started.set()
            await release.wait()
            return set()

        with _frozen_time(now + INDEX_RECHECK_INTERVAL + 1), patch.object(BaseDB, "setup_indexes", slow_recheck):
            recheck = asyncio.create_task(TransactionStateDB.init(db_client=self.db_client))
            await started.wait()
            # the other callers return while the recheck is still held
            others = await asyncio.wait_for(
                asyncio.gather(*[TransactionStateDB.init(db_client=self.db_client) for _ in range(5)]), timeout=1
            )
            assert all(db is not None for db in others)
            assert not recheck.done()
            release.set()
            assert await recheck is not None
        assert calls == 1

    async def test_finalizer_registered_once_per_client(self: Self) -> None:
        db = TransactionStateDB(db_client=self.db_client)
        with patch("auth_server.db.client.weakref.finalize") as mock_finalize:
            for _ in range(3):
                get_index_state(db, INDEXES)
                get_index_state(db, {"other": {}})
                clear_index_states()
            assert mock_finalize.call_count == 1
        assert id(self.db_client) in _finalized_clients
        # the patched finalizer never runs, forget the client so that a later client reusing the id gets one
        _finalized_clients.discard(id(self.db_client))

    async def test_finalizer_forgets_client_states(self: Self) -> None:
        client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        client_id = id(client)
        get_index_state(TransactionStateDB(db_client=client), INDEXES)
        get_index_state(TransactionStateDB(db_client=client), {"other": {}})
        assert client_id in _finalized_clients
        client.close()
        del client
        gc.collect()
        assert client_id not in _finalized_clients
        assert not [key for key in _index_states if key[0] == client_id]

    async def test_index_state_is_per_collection(self: Self) -> None:
        tx_db = TransactionStateDB(db_client=self.db_client)
        nonce_db = ProofNonceDB(db_client=self.db_client, ttl=timedelta(seconds=60))
        assert get_index_state(tx_db, INDEXES) is get_index_state(tx_db, INDEXES)
        assert get_index_state(tx_db, INDEXES) is not get_index_state(nonce_db, INDEXES)
        assert get_index_state(tx_db, INDEXES) is not get_index_state(tx_db, {"other": {}})


class TestProofNonceDBIndexSetup(IsolatedAsyncioTestCase):
    async def asyncSetUp(self: Self) -> None:
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.db_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        clear_index_states()

    async def asyncTearDown(self: Self) -> None:
        await ProofNonceDB(db_client=self.db_client, ttl=timedelta(seconds=60))._drop_whole_collection()
        self.db_client.close()
        clear_index_states()

    async def test_failed_index_setup_fails_closed(self: Self) -> None:
        with (
            patch.object(BaseDB, "setup_indexes", AsyncMock(return_value={"unique-key-fingerprint-nonce"})),
            pytest.raises(RuntimeError, match="unique-key-fingerprint-nonce"),
        ):
            await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))

    async def test_failed_ttl_index_fails_closed(self: Self) -> None:
        with (
            patch.object(BaseDB, "setup_indexes", AsyncMock(return_value={"auto-discard-expires-at"})),
            pytest.raises(RuntimeError, match="auto-discard-expires-at"),
        ):
            await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))

    async def test_failed_stale_index_drop_does_not_raise(self: Self) -> None:
        with patch.object(BaseDB, "setup_indexes", AsyncMock(return_value={"auto-discard-300"})):
            db = await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
        assert db is not None

    async def test_required_failure_backs_off(self: Self) -> None:
        now = time.monotonic()
        mock_setup = AsyncMock(return_value={"unique-key-fingerprint-nonce"})
        mock_delete = AsyncMock()
        with (
            patch.object(BaseDB, "setup_indexes", mock_setup),
            patch("motor.motor_asyncio.AsyncIOMotorCollection.delete_many", mock_delete),
        ):
            with _frozen_time(now), pytest.raises(RuntimeError):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_setup.call_count == 1
            assert mock_delete.call_count == 1
            # within the error back-off it fails again, without cleanup or setup
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL - 1), pytest.raises(RuntimeError):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_setup.call_count == 1
            assert mock_delete.call_count == 1
            # after the back-off both run again
            mock_setup.return_value = set()
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_setup.call_count == 2
            assert mock_delete.call_count == 2

    async def test_cleanup_only_runs_with_setup(self: Self) -> None:
        mock_delete = AsyncMock()
        with patch("motor.motor_asyncio.AsyncIOMotorCollection.delete_many", mock_delete):
            for _ in range(3):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_delete.call_count == 1
            # the indexes do not depend on the ttl, a different ttl shares the setup
            await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=120))
            assert mock_delete.call_count == 1

    async def test_cleanup_runs_on_every_setup(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        mock_delete = AsyncMock()
        with (
            patch("motor.motor_asyncio.AsyncIOMotorCollection.delete_many", mock_delete),
            patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=ServerSelectionTimeoutError("down")),
        ):
            # a failing setup before the first success reruns the cleanup on retry
            with _frozen_time(now), pytest.raises(ServerSelectionTimeoutError):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_delete.call_count == 1
            with _frozen_time(now + INDEX_ERROR_RETRY_INTERVAL - 1), pytest.raises(MongoUnavailable):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_delete.call_count == 1
        with (
            patch("motor.motor_asyncio.AsyncIOMotorCollection.delete_many", mock_delete),
            patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup,
        ):
            first_good_at = now + INDEX_ERROR_RETRY_INTERVAL + 1
            with _frozen_time(first_good_at):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_delete.call_count == 2
            # a recheck runs the cleanup again
            with _frozen_time(first_good_at + INDEX_RECHECK_INTERVAL + 1):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_setup.call_count == 2
            assert mock_delete.call_count == 3

    async def test_backfill_runs_on_recheck(self: Self) -> None:
        now = time.monotonic()
        with _frozen_time(now):
            db = await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
        # an instance running older code writes a nonce without expires_at after the first good setup
        created_at = utc_now().replace(microsecond=0)
        await db._coll.insert_one({"key_fingerprint": "fp", "nonce": "legacy", "created_at": created_at})
        with _frozen_time(now + INDEX_RECHECK_INTERVAL - 1):
            await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
        doc = await db._coll.find_one({"nonce": "legacy"})
        assert doc is not None
        assert "expires_at" not in doc
        with _frozen_time(now + INDEX_RECHECK_INTERVAL + 1):
            await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
        doc = await db._coll.find_one({"nonce": "legacy"})
        assert doc is not None
        assert doc["expires_at"] == created_at + timedelta(seconds=60)

    async def test_failing_backfill_on_recheck_keeps_good_store(self: Self) -> None:
        now = time.monotonic()
        with _frozen_time(now):
            await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
        recheck_at = now + INDEX_RECHECK_INTERVAL + 1
        mock_update = AsyncMock(side_effect=ServerSelectionTimeoutError("down"))
        with patch("motor.motor_asyncio.AsyncIOMotorCollection.update_many", mock_update):
            with _frozen_time(recheck_at):
                assert await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60)) is not None
            assert mock_update.call_count == 1
            with _frozen_time(recheck_at + INDEX_ERROR_RETRY_INTERVAL - 1):
                assert await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60)) is not None
            assert mock_update.call_count == 1
        state = get_index_state(ProofNonceDB(db_client=self.db_client, ttl=timedelta(seconds=60)), INDEXES_PROOF_NONCE)
        assert state.last_good is True
        assert state.next_setup_at == recheck_at + INDEX_ERROR_RETRY_INTERVAL

    async def test_failing_backfill_before_first_good_setup_is_a_setup_error(self: Self) -> None:
        now = time.monotonic()
        mock_update = AsyncMock(side_effect=ServerSelectionTimeoutError("down"))
        with patch("motor.motor_asyncio.AsyncIOMotorCollection.update_many", mock_update):
            with _frozen_time(now), pytest.raises(ServerSelectionTimeoutError):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            with _frozen_time(now + 1), pytest.raises(MongoUnavailable, match="proof_nonces"):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_update.call_count == 1

    async def test_failing_cleanup_is_a_setup_error(self: Self) -> None:
        now = time.monotonic()
        mock_delete = AsyncMock(side_effect=ServerSelectionTimeoutError("down"))
        with patch("motor.motor_asyncio.AsyncIOMotorCollection.delete_many", mock_delete):
            with _frozen_time(now), pytest.raises(ServerSelectionTimeoutError):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            with _frozen_time(now + 1), pytest.raises(MongoUnavailable, match="proof_nonces"):
                await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            assert mock_delete.call_count == 1

    async def test_required_indexes_derived_from_indexes(self: Self) -> None:
        with patch("auth_server.db.proof_nonce.ensure_indexes", AsyncMock()) as mock_ensure:
            await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
            await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=120))
        expected = frozenset({"auto-discard-expires-at", "unique-key-fingerprint-nonce"})
        # neither the index names nor the required set depend on the ttl
        for call in mock_ensure.call_args_list:
            assert call.kwargs["required"] == expected
            assert frozenset(call.kwargs["indexes"]) == expected

    async def test_index_setup_ok(self: Self) -> None:
        db = await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
        assert await db.check_and_store(key_fingerprint="fp", nonce="n") is True
        assert await db.check_and_store(key_fingerprint="fp", nonce="n") is False

    async def test_nonce_expires_at(self: Self) -> None:
        db = await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
        assert await db.check_and_store_all(key_fingerprint="fp", nonces=["a", "b"]) is True
        docs = await db._coll.find({}).to_list(length=None)
        assert len(docs) == 2
        for doc in docs:
            assert doc["expires_at"] == doc["created_at"] + timedelta(seconds=60)

    async def test_different_ttls_share_collection(self: Self) -> None:
        # two instances with different ttls, each with its own client and so its own index setup state
        other_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        try:
            now = time.monotonic()
            with _frozen_time(now):
                db_a = await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
                db_b = await ProofNonceDB.init(db_client=other_client, ttl=timedelta(seconds=120))
            # rechecks of both after the other's setup do not fail a required index
            with _frozen_time(now + INDEX_RECHECK_INTERVAL + 1):
                db_a = await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
                db_b = await ProofNonceDB.init(db_client=other_client, ttl=timedelta(seconds=120))
            state_a = get_index_state(db_a, INDEXES_PROOF_NONCE)
            state_b = get_index_state(db_b, INDEXES_PROOF_NONCE)
            assert state_a is not state_b
            assert state_a.indexed and state_a.last_good
            assert state_b.indexed and state_b.last_good
            indexes = await db_a._coll.index_information()
            assert set(indexes) == {"_id_", "auto-discard-expires-at", "unique-key-fingerprint-nonce"}
            assert await db_a.check_and_store(key_fingerprint="fp", nonce="a") is True
            assert await db_b.check_and_store(key_fingerprint="fp", nonce="b") is True
            docs = {doc["nonce"]: doc async for doc in db_a._coll.find({})}
            assert docs["a"]["expires_at"] == docs["a"]["created_at"] + timedelta(seconds=60)
            assert docs["b"]["expires_at"] == docs["b"]["created_at"] + timedelta(seconds=120)
        finally:
            other_client.close()

    async def test_migrates_legacy_nonces_and_ttl_index(self: Self) -> None:
        coll = self.db_client["auth_server"]["proof_nonces"]
        created_at = utc_now().replace(microsecond=0)
        await coll.insert_one({"key_fingerprint": "fp", "nonce": "legacy", "created_at": created_at})
        await coll.create_index([("created_at", 1)], expireAfterSeconds=300, name="auto-discard-300")
        db = await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
        doc = await coll.find_one({"nonce": "legacy"})
        assert doc is not None
        assert doc["expires_at"] == created_at + timedelta(seconds=60)
        indexes = await coll.index_information()
        assert set(indexes) == {"_id_", "auto-discard-expires-at", "unique-key-fingerprint-nonce"}
        assert indexes["auto-discard-expires-at"]["expireAfterSeconds"] == 0
        assert indexes["auto-discard-expires-at"]["key"] == [("expires_at", 1)]
        # the legacy nonce still blocks a replay
        assert await db.check_and_store(key_fingerprint="fp", nonce="legacy") is False


class TestTransactionStateRepr(TestCase):
    def test_secrets_are_not_in_repr_or_str(self: Self) -> None:
        secret_fields = (
            "continue_access_token",
            "token_management_access_token",
            "interaction_csrf_token",
            "interaction_session_id",
            "interaction_reference",
            "user_code",
            "continue_reference",
            "token_reference",
        )
        state = TestState(
            grant_request=GrantRequest(
                access_token=AccessTokenRequest(flags=[AccessTokenFlags.BEARER]), client="client-key-ref"
            ),
            flow_name="test",
            **{name: f"secret-{name}" for name in secret_fields},
        )
        for rendered in (repr(state), str(state), f"{state}"):
            assert "secret-" not in rendered
            assert state.transaction_id in rendered
