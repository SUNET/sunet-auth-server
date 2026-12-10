import logging
import math
from datetime import datetime, timedelta
from typing import Any, NamedTuple, Self

from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from auth_server.db.client import BaseDB, ensure_indexes, get_motor_client, required_index_names
from auth_server.time_utils import utc_now

__author__ = "lundberg"

logger = logging.getLogger(__name__)

# The TTL index only removes old documents, expiry is always checked when reading, as the TTL monitor is late. The
# index is not required: without it the documents stay, but the limiter works.
INDEXES: dict[str, dict[str, Any]] = {
    "auto-discard-expires-at": {"key": [("expires_at", 1)], "expireAfterSeconds": 0},
}

RESERVE_ATTEMPTS = 5
CONTENTION_RETRY_AFTER = timedelta(seconds=1)


def _ms(dt: datetime) -> datetime:
    """Truncate to the millisecond precision MongoDB stores"""
    return dt.replace(microsecond=dt.microsecond // 1000 * 1000)


class Reservation(NamedTuple):
    attempts: int
    retry_after: timedelta | None  # set if the client is blocked, and then nothing was counted
    window: datetime  # the end of the window that was reserved in, identifies the window for release()


class UserCodeAttemptDB(BaseDB):
    """User code attempts per client, one document per client with a fixed window. Needs MongoDB 4.2+."""

    def __init__(self: Self, db_client: AsyncIOMotorClient) -> None:
        super().__init__(db_client=db_client, db_name="auth_server", collection="user_code_attempts")

    @classmethod
    async def init(cls: type["UserCodeAttemptDB"], db_client: AsyncIOMotorClient) -> "UserCodeAttemptDB":
        db = cls(db_client=db_client)
        await ensure_indexes(db, indexes=INDEXES, required=required_index_names(INDEXES))
        return db

    async def reserve(self: Self, ip: str, max_failures: int, window: timedelta) -> Reservation:
        """
        Atomically reserve one attempt for ip, before the code is looked up.

        The attempt is counted when the document is missing, the window has ended (a new window starts) or the count is
        below max_failures. Otherwise ip is blocked and nothing is counted. A reservation that turns out to be no guess
        is given back with release().
        """
        now = _ms(utc_now())
        in_window = {"$gt": ["$expires_at", now]}
        update = [
            {
                "$set": {
                    "count": {"$cond": [in_window, {"$add": ["$count", 1]}, 1]},
                    "expires_at": {"$cond": [in_window, "$expires_at", _ms(now + window)]},
                }
            }
        ]
        query = {"_id": ip, "$or": [{"expires_at": {"$lte": now}}, {"count": {"$lt": max_failures}}]}
        for _ in range(RESERVE_ATTEMPTS):
            try:
                doc = await self._coll.find_one_and_update(
                    query, update, upsert=True, return_document=ReturnDocument.AFTER
                )
                return Reservation(attempts=int(doc["count"]), retry_after=None, window=doc["expires_at"])
            except DuplicateKeyError:
                # either the document exists and is blocked, or the upsert raced with another reservation or release
                existing = await self._coll.find_one({"_id": ip})
                if existing is not None and existing["expires_at"] > now and existing["count"] >= max_failures:
                    return Reservation(
                        attempts=int(existing["count"]),
                        retry_after=existing["expires_at"] - now,
                        window=existing["expires_at"],
                    )
        # Only heavy parallel use of one key gets here: the counter was full at every upsert but had a free slot at
        # every read. The store works, so answer as blocked. Raising would make the caller fail open.
        logger.warning("could not reserve a user code attempt due to contention, treating the client as blocked")
        return Reservation(attempts=max_failures, retry_after=CONTENTION_RETRY_AFTER, window=now)

    async def release(self: Self, ip: str, reservation: Reservation) -> None:
        """
        Give back a reservation, if the window it was made in is still the current one.

        The window is matched exactly, so that a reservation from an ended window can not take back an attempt
        that was counted in a new window.
        """
        now = _ms(utc_now())
        await self._coll.update_one(
            {"_id": ip, "expires_at": {"$eq": reservation.window, "$gt": now}, "count": {"$gt": 0}},
            {"$inc": {"count": -1}},
        )


def retry_after_seconds(remaining: timedelta) -> int:
    return max(1, math.ceil(remaining.total_seconds()))


async def get_user_code_attempt_db() -> UserCodeAttemptDB | None:
    mongo_client = await get_motor_client()
    if mongo_client is not None:
        return await UserCodeAttemptDB.init(db_client=mongo_client)
    return None
