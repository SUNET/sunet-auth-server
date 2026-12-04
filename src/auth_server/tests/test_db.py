import asyncio
import time
from datetime import timedelta
from typing import Any, Self
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

import pytest
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError, OperationFailure, ServerSelectionTimeoutError

from auth_server.db.client import BaseDB, MultipleDocumentsReturned
from auth_server.db.mongo_cache import MongoCache
from auth_server.db.proof_nonce import ProofNonceDB
from auth_server.db.transaction_state import (
    INDEX_RETRY_INTERVAL,
    INDEXES,
    FlowState,
    TestState,
    TransactionStateDB,
    _get_index_state,
    get_transaction_state_db,
)
from auth_server.models.gnap import AccessTokenFlags, AccessTokenRequest, Client, GrantRequest, Key, Proof, ProofMethod
from auth_server.testing import MongoTemporaryInstance

__author__ = "lundberg"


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
        await self.base_db.setup_indexes(indexes)
        with pytest.raises(DuplicateKeyError):
            await self.base_db._coll.insert_one({"unique_key": "value_25"})

        # change index
        indexes = {
            "unique_key": {"key": [("unique_key", 1)]},
        }
        await self.base_db.setup_indexes(indexes)
        await self.base_db._coll.insert_one({"unique_key": "value_25"})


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
        await self.transaction_state_db.save(state=state, expires_in=timedelta(minutes=10))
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


class TestTransactionStateDBIndexSetup(IsolatedAsyncioTestCase):
    async def asyncSetUp(self: Self) -> None:
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.db_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        self.other_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)

    async def asyncTearDown(self: Self) -> None:
        await TransactionStateDB(db_client=self.db_client)._drop_whole_collection()
        self.db_client.close()
        self.other_client.close()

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

    async def test_failing_create_index_does_not_break_init(self: Self) -> None:
        with patch(
            "motor.motor_asyncio.AsyncIOMotorCollection.create_index",
            AsyncMock(side_effect=OperationFailure("index build failed")),
        ):
            db = await TransactionStateDB.init(db_client=self.db_client)
        # requests still work
        state = TestState(
            flow_name="TestFlow",
            grant_request=GrantRequest(
                client=Client(key=Key(proof=Proof(method=ProofMethod.TEST))),
                access_token=AccessTokenRequest(flags=[AccessTokenFlags.BEARER]),
            ),
        )
        await db.save(state=state, expires_in=timedelta(minutes=10))
        assert await db.get_state_by_transaction_id(transaction_id=state.transaction_id) is not None
        assert INDEXES["auto-discard"]["key"] == [("expires_at", 1)]  # constant not mutated
        # a failed index build is not treated as success
        assert _get_index_state(self.db_client).indexed is False

    async def test_failed_index_setup_is_retried_after_backoff(self: Self) -> None:
        original = BaseDB.setup_indexes
        now = time.monotonic()
        with patch.object(BaseDB, "setup_indexes", autospec=True, side_effect=original) as mock_setup:
            with (
                patch("auth_server.db.transaction_state.time.monotonic", return_value=now),
                patch(
                    "motor.motor_asyncio.AsyncIOMotorCollection.create_index",
                    AsyncMock(side_effect=OperationFailure("index build failed")),
                ),
            ):
                await TransactionStateDB.init(db_client=self.db_client)
                assert _get_index_state(self.db_client).indexed is False
                assert mock_setup.call_count == 1
            # within the back-off no new attempt is made
            with patch("auth_server.db.transaction_state.time.monotonic", return_value=now + INDEX_RETRY_INTERVAL - 1):
                await TransactionStateDB.init(db_client=self.db_client)
                assert mock_setup.call_count == 1
                assert _get_index_state(self.db_client).indexed is False
            # after the back-off it retries and, as create_index now works, becomes indexed
            with patch("auth_server.db.transaction_state.time.monotonic", return_value=now + INDEX_RETRY_INTERVAL + 1):
                await TransactionStateDB.init(db_client=self.db_client)
                assert mock_setup.call_count == 2
                assert _get_index_state(self.db_client).indexed is True
                await TransactionStateDB.init(db_client=self.db_client)
                assert mock_setup.call_count == 2

    async def test_setup_failure_is_not_cached(self: Self) -> None:
        original = BaseDB.setup_indexes
        calls = 0

        async def flaky(self_: BaseDB, indexes: dict[str, Any]) -> bool:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise ServerSelectionTimeoutError("mongo down")
            return await original(self_, indexes)

        with patch.object(BaseDB, "setup_indexes", flaky):
            with pytest.raises(ServerSelectionTimeoutError):
                await TransactionStateDB.init(db_client=self.db_client)
            await TransactionStateDB.init(db_client=self.db_client)
            await TransactionStateDB.init(db_client=self.db_client)
        assert calls == 2


class TestProofNonceDBIndexSetup(IsolatedAsyncioTestCase):
    async def asyncSetUp(self: Self) -> None:
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.db_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)

    async def asyncTearDown(self: Self) -> None:
        await ProofNonceDB(db_client=self.db_client, ttl=timedelta(seconds=60))._drop_whole_collection()
        self.db_client.close()

    async def test_failed_index_setup_fails_closed(self: Self) -> None:
        with (
            patch.object(BaseDB, "setup_indexes", AsyncMock(return_value=False)),
            pytest.raises(RuntimeError, match="replay protection"),
        ):
            await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))

    async def test_index_setup_ok(self: Self) -> None:
        db = await ProofNonceDB.init(db_client=self.db_client, ttl=timedelta(seconds=60))
        assert await db.check_and_store(key_fingerprint="fp", nonce="n") is True
        assert await db.check_and_store(key_fingerprint="fp", nonce="n") is False
