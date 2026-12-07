import logging
from collections import deque
from datetime import timedelta
from time import monotonic
from typing import Any, Self

from motor.motor_asyncio import AsyncIOMotorClient
from pymongo.errors import BulkWriteError

from auth_server.db.client import (
    BaseDB,
    clear_motor_client_cache,
    ensure_indexes,
    get_motor_client,
    required_index_names,
)
from auth_server.time_utils import utc_now

__author__ = "lundberg"

logger = logging.getLogger(__name__)

DUPLICATE_KEY_ERROR_CODE = 11000

# Replay protection depends on the unique index, and the nonces must expire, so a failure of either fails the request
# instead of handing out a store without replay protection. A failed drop of a stale index does not.
# Every nonce carries its own expiry time, so the indexes do not depend on the configured ttl and instances with
# different ttls can share the collection. The previous auto-discard-<ttl> indexes on created_at are dropped as
# unknown indexes by the first setup.
INDEXES: dict[str, dict[str, Any]] = {
    "auto-discard-expires-at": {
        "key": [("expires_at", 1)],
        "expireAfterSeconds": 0,
        "required": True,
    },
    "unique-key-fingerprint-nonce": {
        "key": [("key_fingerprint", 1), ("nonce", 1)],
        "unique": True,
        "required": True,
    },
}


class ProofNonceDB(BaseDB):
    """Remembers signature nonces for as long as a signature carrying them could still be accepted."""

    def __init__(self: Self, db_client: AsyncIOMotorClient, ttl: timedelta) -> None:
        super().__init__(db_client=db_client, db_name="auth_server", collection="proof_nonces")
        self.ttl = ttl

    @classmethod
    async def init(cls: type["ProofNonceDB"], db_client: AsyncIOMotorClient, ttl: timedelta) -> "ProofNonceDB":
        db = cls(db_client=db_client, ttl=ttl)
        ttl_ms = int(ttl.total_seconds() * 1000)

        async def migrate_nonces() -> None:
            # runs before every setup, also rechecks, see ensure_indexes: during a rolling deploy instances running
            # older code may still write nonces without expires_at
            # leftovers from before nonces were scoped by key fingerprint would all collide in the unique index
            await db._coll.delete_many({"key_fingerprint": {"$exists": False}})
            # nonces stored before expires_at was added would never be removed by the TTL index
            await db._coll.update_many(
                {"expires_at": {"$exists": False}},
                [{"$set": {"expires_at": {"$add": ["$created_at", ttl_ms]}}}],
            )

        await ensure_indexes(
            db,
            indexes=INDEXES,
            required=required_index_names(INDEXES),
            before_setup=migrate_nonces,
        )
        return db

    async def check_and_store(self: Self, key_fingerprint: str, nonce: str) -> bool:
        """Store the nonce. Returns False if the nonce has been seen before for this key."""
        return await self.check_and_store_all(key_fingerprint=key_fingerprint, nonces=[nonce])

    async def check_and_store_all(self: Self, key_fingerprint: str, nonces: list[str]) -> bool:
        """
        Store all the nonces. Returns False if any of them has been seen before for this key.

        The key fingerprint identifies the key material and proof parameters, not the client chosen kid.

        The nonces are inserted in one unordered bulk write. If some of them were already stored the others are still
        inserted and kept: the caller rejects the request, and a retry of the same request must stay rejected.
        """
        now = utc_now()
        expires_at = now + self.ttl
        documents = [
            {"key_fingerprint": key_fingerprint, "nonce": nonce, "created_at": now, "expires_at": expires_at}
            for nonce in dict.fromkeys(nonces)  # the same nonce twice in one request is one nonce
        ]
        if not documents:
            return True
        try:
            await self._coll.insert_many(documents, ordered=False)
        except BulkWriteError as e:
            if all(error.get("code") == DUPLICATE_KEY_ERROR_CODE for error in e.details.get("writeErrors", [])):
                return False
            raise
        return True


class InMemoryProofNonceStore:
    """Single process fallback used when there is no database. Does not protect multiple workers/instances."""

    def __init__(self: Self, ttl: timedelta) -> None:
        self.ttl = ttl
        self._seen: dict[tuple[str, str], float] = {}
        # the ttl is the same for every nonce so they expire in the order they were stored
        self._expiry_queue: deque[tuple[float, tuple[str, str]]] = deque()

    async def check_and_store(self: Self, key_fingerprint: str, nonce: str) -> bool:
        return await self.check_and_store_all(key_fingerprint=key_fingerprint, nonces=[nonce])

    # async to match the interface of ProofNonceDB, nothing here needs to wait
    async def check_and_store_all(self: Self, key_fingerprint: str, nonces: list[str]) -> bool:  # NOSONAR
        """Store all the nonces, or none of them if any has been seen before for this key."""
        now = monotonic()
        while self._expiry_queue and self._expiry_queue[0][0] <= now:
            _, expired = self._expiry_queue.popleft()
            self._seen.pop(expired, None)
        keys = [(key_fingerprint, nonce) for nonce in dict.fromkeys(nonces)]
        if any(key in self._seen for key in keys):
            return False
        expires = now + self.ttl.total_seconds()
        for key in keys:
            self._seen[key] = expires
            self._expiry_queue.append((expires, key))
        return True


_in_memory_store: InMemoryProofNonceStore | None = None


def clear_proof_nonce_cache() -> None:
    """Forget cached state, including the shared mongo clients. For tests that drop the collection or change config."""
    global _in_memory_store  # noqa: PLW0603
    _in_memory_store = None
    clear_motor_client_cache()


async def get_proof_nonce_store(ttl: timedelta) -> ProofNonceDB | InMemoryProofNonceStore:
    global _in_memory_store  # noqa: PLW0603
    mongo_client = await get_motor_client()
    if mongo_client is not None:
        # index setup runs once per client, see ensure_indexes
        return await ProofNonceDB.init(db_client=mongo_client, ttl=ttl)
    if _in_memory_store is None or _in_memory_store.ttl != ttl:
        logger.warning("no database configured, httpsig nonces are only remembered in this process")
        _in_memory_store = InMemoryProofNonceStore(ttl=ttl)
    return _in_memory_store
