import asyncio
import logging
import threading
from collections.abc import AsyncGenerator, Mapping
from typing import Any, Self
from weakref import WeakKeyDictionary

from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import MongoClient, WriteConcern
from pymongo.errors import OperationFailure

from auth_server.config import AuthServerConfig, load_config

__author__ = "lundberg"

logger = logging.getLogger(__name__)


# Motor clients are bound to the event loop they are used in, so there is one client per running loop and uri.
# Value: {mongo uri: client}. After a uri change the previous client is kept, as in-flight requests may still use it,
# until the loop's last lifespan ends or the loop is closed. The client references its loop, so the weak key alone
# does not free an entry; entries for closed loops are pruned explicitly in get_motor_client.
_motor_clients: WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, AsyncIOMotorClient]] = WeakKeyDictionary()


_motor_clients_lock = threading.Lock()


def _close_client(client: AsyncIOMotorClient) -> None:
    try:
        client.close()
    except Exception as e:  # closing a client whose loop is already gone must not break the caller
        logger.warning(f"failed to close mongo client: {e}")


def clear_motor_client_cache() -> None:
    """Close all cached clients and forget them. Sync so that it can be used from test helpers."""
    with _motor_clients_lock:
        clients = [client for by_uri in _motor_clients.values() for client in by_uri.values()]
        _motor_clients.clear()
    for client in clients:
        _close_client(client)


# Number of running lifespans per loop. Lifespans only close the client of their own loop, and only the last
# one on a loop does so, so overlapping lifespans do not close each other's client.
_lifespan_users: WeakKeyDictionary[asyncio.AbstractEventLoop, int] = WeakKeyDictionary()


def acquire_motor_lifespan() -> None:
    """Register an app lifespan running on the current event loop."""
    loop = asyncio.get_running_loop()
    with _motor_clients_lock:
        _lifespan_users[loop] = _lifespan_users.get(loop, 0) + 1


def release_motor_lifespan() -> None:
    """Unregister an app lifespan; close the current loop's client when it was the last one on this loop."""
    loop = asyncio.get_running_loop()
    clients: list[AsyncIOMotorClient] = []
    with _motor_clients_lock:
        users = _lifespan_users.get(loop, 0) - 1
        if users > 0:
            _lifespan_users[loop] = users
            return
        _lifespan_users.pop(loop, None)
        clients = list(_motor_clients.pop(loop, {}).values())
    for client in clients:
        _close_client(client)


def _pop_closed_loop_clients() -> list[AsyncIOMotorClient]:
    """Remove and return the clients of closed loops (a new loop per request, as the test client does)."""
    with _motor_clients_lock:
        closed = [loop for loop in _motor_clients if loop.is_closed()]
        return [client for loop in closed for client in _motor_clients.pop(loop).values()]


async def get_motor_client() -> AsyncIOMotorClient | None:
    """Return the motor client for the running event loop and configured mongo uri, creating it if needed."""
    to_close = _pop_closed_loop_clients()
    try:
        config = load_config()
        if config.mongo_uri is None:
            return None
        uri = config.mongo_uri
        loop = asyncio.get_running_loop()
        with _motor_clients_lock:
            cached = _motor_clients.get(loop, {}).get(uri)
            if cached is not None:
                return cached
        # Construct outside the lock: an SRV uri does blocking DNS resolution that must not stall other loops.
        client = AsyncIOMotorClient(uri, tz_aware=True)
        with _motor_clients_lock:
            by_uri = _motor_clients.setdefault(loop, {})
            current = by_uri.setdefault(uri, client)
        if current is not client:
            # lost a race for this loop and uri; use the published client and discard ours
            to_close.append(client)
        return current
    finally:
        # also runs on the None return and when the constructor raised, so pruned clients are never leaked
        for old_client in to_close:
            _close_client(old_client)


def create_sync_mongo_client(config: AuthServerConfig) -> MongoClient | None:
    """Create a sync pymongo client with explicit timeouts, so an unavailable Mongo fails fast instead of after 30 s"""
    if config.mongo_uri is None:
        return None
    return MongoClient(
        config.mongo_uri,
        tz_aware=True,
        serverSelectionTimeoutMS=int(config.mongo_server_selection_timeout.total_seconds() * 1000),
        connectTimeoutMS=int(config.mongo_connect_timeout.total_seconds() * 1000),
        socketTimeoutMS=int(config.mongo_socket_timeout.total_seconds() * 1000),
    )


async def get_mongo_client() -> MongoClient | None:
    return create_sync_mongo_client(load_config())


class DBError(Exception):
    pass


class MultipleDocumentsReturned(DBError):
    pass


class BaseDB:
    """Base class for common db operations"""

    def __init__(
        self: Self, db_client: AsyncIOMotorClient, db_name: str, collection: str, safe_writes: bool = False
    ) -> None:
        self._conn = db_client
        self._db_name = db_name
        self._coll_name = collection
        self._db = self._conn[db_name]
        self._coll = self._db[collection]
        if safe_writes:
            self._coll = self._coll.with_options(write_concern=WriteConcern(w="majority"))

    def __repr__(self: Self) -> str:
        return f"<AsyncBaseDB {self.__class__.__name__}: {self._db_name}.{self._coll_name}>"

    __str__ = __repr__

    async def _drop_whole_collection(self: Self) -> None:
        """
        Drop the whole collection. Should ONLY be used in testing, obviously.
        :return:
        """
        logger.warning(f"{self!s} Dropping collection {self._coll_name!r}")
        return await self._coll.drop()

    async def _get_all_docs(self: Self) -> AsyncGenerator[Mapping]:
        """
        Return all the documents in the database.
        """
        async for doc in self._get_documents_by_filter(spec={}):
            yield doc

    async def _get_document_by_attr(self: Self, attr: str, value: str) -> Mapping | None:
        """
        Return the document in the MongoDB matching field=value

        :param attr: The name of a field
        :param value: The field value
        :return: document dict or None
        """
        if value is None:
            raise DBError(f"Missing value to filter docs by {attr}")

        docs = await self._coll.find({attr: value}).to_list(length=2)  # Try to get two docs for multiple check
        doc_count = len(docs)
        if doc_count == 0:
            return None
        elif doc_count > 1:
            raise MultipleDocumentsReturned(f"Multiple matching documents for {attr}={repr(value)}")
        return docs[0]

    async def _get_documents_by_attr(self: Self, attr: str, value: str) -> AsyncGenerator[Mapping]:
        """
        Return the document in the MongoDB matching field=value

        :param attr: The name of a field
        :param value: The field value
        :return: A document dict
        :raise DocumentDoesNotExist: No document matching the search criteria
        """
        async for doc in self._get_documents_by_filter(spec={attr: value}):
            yield doc

    async def _get_documents_by_filter(
        self: Self,
        spec: dict[str, Any],
        fields: dict[str, bool] | list[str] | None = None,
        skip: int | None = None,
        limit: int | None = None,
    ) -> AsyncGenerator[Mapping]:
        """
        Locate documents in the db using a custom search filter.

        :param spec: the search filter
        :param fields: the fields to include/exclude in the search result
        :param skip: Number of documents to skip before returning result
        :param limit: Limit documents returned to this number
        """
        if fields is not None:
            cursor = self._coll.find(filter=spec, projection=fields)
        else:
            cursor = self._coll.find(filter=spec)

        if skip is not None:
            cursor = cursor.skip(skip=skip)
        if limit is not None:
            cursor = cursor.limit(limit=limit)

        async for doc in cursor:
            yield doc

    async def db_count(self: Self, spec: dict | None = None, limit: int | None = None) -> int:
        """
        Return number of entries in the collection.

        :return: Document count
        """
        args: dict[Any, Any] = {"filter": {}}
        if spec:
            args["filter"] = spec
        if limit:
            args["limit"] = limit
        return await self._coll.count_documents(**args)

    async def remove_document(self: Self, spec_or_id: dict | ObjectId) -> bool:
        """
        Remove a document in the db given the _id or dict spec.

        :param spec_or_id: spec or document id (_id)
        """
        if isinstance(spec_or_id, ObjectId):
            spec_or_id = {"_id": spec_or_id}
        result = await self._coll.delete_one(spec_or_id)
        return result.acknowledged

    async def setup_indexes(self: Self, indexes: dict[str, Any]) -> bool:
        """
        To update an index add a new item in indexes and remove the previous version.

        An OperationFailure for one index is logged and does not stop the other indexes from being set up.

        :return: True if all indexes were dropped/created successfully, False if any operation failed
        """
        # indexes={'index-name': {'key': [('key', 1)], 'param1': True, 'param2': False}, }  # noqa: ERA001
        # http://docs.mongodb.org/manual/reference/method/db.collection.ensureIndex/
        default_indexes = ["_id_"]  # _id_ index can not be deleted from a mongo collection
        current_indexes = await self._coll.index_information()
        success = True
        for name in current_indexes:
            if name not in indexes and name not in default_indexes:
                try:
                    await self._coll.drop_index(name)
                except OperationFailure as e:
                    logger.error(f"failed to drop index {name}: {e}")
                    success = False
        for name, params in indexes.items():
            if name not in current_indexes:
                # copy so that a shared (module level) indexes definition is not mutated
                index_params = dict(params)
                key = index_params.pop("key")
                index_params["name"] = name
                try:
                    await self._coll.create_index(key, **index_params)
                except OperationFailure as e:
                    logger.error(f"failed to create index {name}: {e}")
                    success = False
        return success
