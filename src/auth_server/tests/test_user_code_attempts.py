import asyncio
from datetime import timedelta
from typing import Self
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from motor.motor_asyncio import AsyncIOMotorClient
from pymongo.errors import DuplicateKeyError

from auth_server.db.client import BaseDB, clear_index_states
from auth_server.db.user_code_attempts import UserCodeAttemptDB, retry_after_seconds
from auth_server.testing import MongoTemporaryInstance
from auth_server.time_utils import utc_now

__author__ = "lundberg"

WINDOW = timedelta(minutes=10)


class TestUserCodeAttemptDB(IsolatedAsyncioTestCase):
    async def asyncSetUp(self: Self) -> None:
        self.mongo_db = MongoTemporaryInstance.get_instance()
        self.db_client = AsyncIOMotorClient(self.mongo_db.uri, tz_aware=True)
        clear_index_states()
        self.db = await UserCodeAttemptDB.init(db_client=self.db_client)

    async def asyncTearDown(self: Self) -> None:
        await self.db._drop_whole_collection()
        self.db_client.close()
        clear_index_states()

    def _move_clock(self: Self, delta: timedelta) -> None:
        """Move the clock of the store, the stored expiry stays in the future so the TTL monitor can not remove it"""
        patcher = patch("auth_server.db.user_code_attempts.utc_now", return_value=utc_now() + delta)
        patcher.start()
        self.addCleanup(patcher.stop)

    async def test_concurrent_reservations_never_exceed_max(self: Self) -> None:
        results = await asyncio.gather(*[self.db.reserve("203.0.113.7", 10, WINDOW) for _ in range(50)])
        assert sum(1 for r in results if r.retry_after is None) == 10
        assert sum(1 for r in results if r.retry_after is not None) == 40
        doc = await self.db._coll.find_one({"_id": "203.0.113.7"})
        assert doc is not None
        assert doc["count"] == 10

    async def test_reserve_returns_count(self: Self) -> None:
        assert [(await self.db.reserve("a", 5, WINDOW)).attempts for _ in range(3)] == [1, 2, 3]
        assert (await self.db.reserve("b", 5, WINDOW)).attempts == 1

    async def test_blocked_at_max(self: Self) -> None:
        for _ in range(3):
            assert (await self.db.reserve("a", 3, WINDOW)).retry_after is None
        blocked = await self.db.reserve("a", 3, WINDOW)
        assert blocked.retry_after is not None
        assert timedelta(minutes=9) < blocked.retry_after <= WINDOW
        assert (await self.db._coll.find_one({"_id": "a"}))["count"] == 3  # type: ignore[index]
        assert (await self.db.reserve("b", 3, WINDOW)).retry_after is None

    async def test_window_is_fixed(self: Self) -> None:
        await self.db.reserve("a", 5, WINDOW)
        first = (await self.db._coll.find_one({"_id": "a"}))["expires_at"]  # type: ignore[index]
        await self.db.reserve("a", 5, WINDOW)
        assert (await self.db._coll.find_one({"_id": "a"}))["expires_at"] == first  # type: ignore[index]

    async def test_window_expiry_resets_count_and_block(self: Self) -> None:
        for _ in range(3):
            await self.db.reserve("a", 3, WINDOW)
        assert (await self.db.reserve("a", 3, WINDOW)).retry_after is not None
        self._move_clock(WINDOW + timedelta(seconds=1))
        reservation = await self.db.reserve("a", 3, WINDOW)
        assert reservation.retry_after is None
        assert reservation.attempts == 1

    async def test_release_decrements(self: Self) -> None:
        for _ in range(3):
            reservation = await self.db.reserve("a", 5, WINDOW)
        await self.db.release("a", reservation)
        assert (await self.db._coll.find_one({"_id": "a"}))["count"] == 2  # type: ignore[index]

    async def test_release_does_not_go_below_zero_or_create(self: Self) -> None:
        reservation = await self.db.reserve("a", 5, WINDOW)
        await self.db.release("nobody", reservation)
        assert await self.db._coll.find_one({"_id": "nobody"}) is None
        await self.db.release("a", reservation)
        await self.db.release("a", reservation)
        assert (await self.db._coll.find_one({"_id": "a"}))["count"] == 0  # type: ignore[index]

    async def test_release_ignores_expired_window(self: Self) -> None:
        reservation = await self.db.reserve("a", 5, WINDOW)
        self._move_clock(WINDOW + timedelta(seconds=1))
        await self.db.release("a", reservation)
        assert (await self.db._coll.find_one({"_id": "a"}))["count"] == 1  # type: ignore[index]

    async def test_release_ignores_a_new_window(self: Self) -> None:
        old = await self.db.reserve("a", 5, WINDOW)
        self._move_clock(WINDOW + timedelta(seconds=1))
        # another request starts a new window before the slow request of the old window is released
        new = await self.db.reserve("a", 5, WINDOW)
        assert new.window != old.window
        await self.db.release("a", old)
        assert (await self.db._coll.find_one({"_id": "a"}))["count"] == 1  # type: ignore[index]
        await self.db.release("a", new)
        assert (await self.db._coll.find_one({"_id": "a"}))["count"] == 0  # type: ignore[index]

    async def test_ttl_index_created(self: Self) -> None:
        info = await self.db._coll.index_information()
        assert info["auto-discard-expires-at"]["expireAfterSeconds"] == 0
        assert info["auto-discard-expires-at"]["key"] == [("expires_at", 1)]

    async def test_index_failure_does_not_break_the_store(self: Self) -> None:
        clear_index_states()
        with patch.object(BaseDB, "setup_indexes", AsyncMock(return_value={"auto-discard-expires-at"})):
            db = await UserCodeAttemptDB.init(db_client=self.db_client)
        assert (await db.reserve("a", 5, WINDOW)).attempts == 1

    async def test_duplicate_key_race_is_retried_once(self: Self) -> None:
        update = AsyncMock(side_effect=[DuplicateKeyError("E11000"), {"count": 1, "expires_at": utc_now()}])
        with patch.object(self.db._coll, "find_one_and_update", update):
            assert (await self.db.reserve("a", 5, WINDOW)).attempts == 1
        assert update.await_count == 2

    async def test_exhausted_retries_are_blocked_not_raised(self: Self) -> None:
        # raising would make the router fail open and let an uncounted guess through
        update = AsyncMock(side_effect=DuplicateKeyError("E11000"))
        with patch.object(self.db._coll, "find_one_and_update", update):
            reservation = await self.db.reserve("a", 5, WINDOW)
        assert reservation.retry_after is not None
        assert update.await_count == 5

    async def test_concurrent_reservations_and_releases(self: Self) -> None:
        async def reserve_and_release() -> None:
            reservation = await self.db.reserve("a", 3, WINDOW)
            if reservation.retry_after is None:
                await self.db.release("a", reservation)

        async def reserve_and_keep() -> bool:
            return (await self.db.reserve("a", 3, WINDOW)).retry_after is None

        results = await asyncio.gather(
            *[reserve_and_release() for _ in range(30)], *[reserve_and_keep() for _ in range(30)]
        )
        # nothing raised, and never more than the limit of attempts were kept
        kept = sum(1 for result in results if result is True)
        assert kept <= 3
        assert (await self.db._coll.find_one({"_id": "a"}))["count"] == kept  # type: ignore[index]

    def test_retry_after_rounds_up(self: Self) -> None:
        assert retry_after_seconds(timedelta(seconds=0.2)) == 1
        assert retry_after_seconds(timedelta(seconds=59.1)) == 60
