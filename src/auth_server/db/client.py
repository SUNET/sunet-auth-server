import asyncio
import logging
import threading
import time
import weakref
from collections.abc import AsyncGenerator, Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any, Self
from weakref import WeakKeyDictionary

from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import MongoClient, WriteConcern
from pymongo.errors import AutoReconnect, OperationFailure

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
    clear_index_states()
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
        # Same server selection and connect timeouts as the sync client, so an unavailable Mongo fails fast instead
        # of after 30 s. No socket timeout: it would also cut off long running operations such as index builds and
        # nonce migrations. Motor does not block the event loop while waiting, so there is no need for one.
        client = AsyncIOMotorClient(uri, tz_aware=True, **_mongo_timeouts(config, socket_timeout=False))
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


def _mongo_timeouts(config: AuthServerConfig, socket_timeout: bool = True) -> dict[str, Any]:
    """Client timeout options in milliseconds, from the timedelta config settings"""
    timeouts = {
        "serverSelectionTimeoutMS": int(config.mongo_server_selection_timeout.total_seconds() * 1000),
        "connectTimeoutMS": int(config.mongo_connect_timeout.total_seconds() * 1000),
    }
    if socket_timeout:
        timeouts["socketTimeoutMS"] = int(config.mongo_socket_timeout.total_seconds() * 1000)
    return timeouts


def create_sync_mongo_client(config: AuthServerConfig) -> MongoClient | None:
    """Create a sync pymongo client with explicit timeouts, so an unavailable Mongo fails fast instead of after 30 s"""
    if config.mongo_uri is None:
        return None
    return MongoClient(config.mongo_uri, tz_aware=True, **_mongo_timeouts(config))


async def get_mongo_client() -> MongoClient | None:
    return create_sync_mongo_client(load_config())


INDEX_NOT_FOUND_ERROR_CODE = 27


class DBError(Exception):
    pass


class IndexSetupError(Exception):
    """
    Raised by BaseDB.setup_indexes when an index operation raised something else than an OperationFailure.

    The original exception is the __cause__. failed holds the names of the indexes whose drop or create failed or
    that are still missing as the setup stopped before creating them. drops_completed is True if the setup got past
    the drop of unknown indexes, i.e. the exception came from creating an index.
    """

    def __init__(self: Self, message: str, failed: set[str], drops_completed: bool = False) -> None:
        super().__init__(message)
        self.failed = failed
        self.drops_completed = drops_completed

    @property
    def connectivity(self: Self) -> bool:
        """True if the original exception is a connectivity error (AutoReconnect)"""
        return isinstance(self.__cause__, AutoReconnect)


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

    def _lookup_filter(self: Self, spec: dict[str, Any]) -> dict[str, Any]:
        """
        Hook for subclasses to restrict what _get_document_by_attr can find, e.g. to skip expired documents.

        Returns the filter to use for a lookup by the given spec, the spec itself by default.
        """
        return spec

    async def _get_document_by_attr(self: Self, attr: str, value: str) -> Mapping | None:
        """
        Return the document in the MongoDB matching field=value

        :param attr: The name of a field
        :param value: The field value
        :return: document dict or None
        """
        if value is None:
            raise DBError(f"Missing value to filter docs by {attr}")

        docs = await self._coll.find(self._lookup_filter({attr: value})).to_list(length=2)  # two docs for multi check
        doc_count = len(docs)
        if doc_count == 0:
            return None
        elif doc_count > 1:
            raise MultipleDocumentsReturned(f"Multiple matching documents for {attr}")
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

    async def setup_indexes(
        self: Self, indexes: dict[str, Any], drop_unknown: bool = True, drop: Collection[str] | None = None
    ) -> set[str]:
        """
        To update an index add a new item in indexes and remove the previous version.

        An OperationFailure for one index is logged and does not stop the other indexes from being set up. Any other
        exception from a drop or create stops the setup and is raised as IndexSetupError, chained from the original
        exception, so that the failures recorded so far are not lost. An exception from index_information is raised
        as is, as no index operation has been made yet.

        :param indexes: index name to create_index parameters, an optional "required" marker is not passed on
        :param drop_unknown: drop indexes that are not in indexes, if False only missing indexes are created
        :param drop: names of indexes not in indexes to drop if they exist, also when drop_unknown is False
        :return: names of the indexes whose drop or create failed, an empty set if all operations succeeded
        :raises IndexSetupError: if a drop or create raised something else than an OperationFailure
        """
        # indexes={'index-name': {'key': [('key', 1)], 'param1': True, 'param2': False}, }  # noqa: ERA001
        # http://docs.mongodb.org/manual/reference/method/db.collection.ensureIndex/
        default_indexes = ["_id_"]  # _id_ index can not be deleted from a mongo collection
        drop = drop or ()
        current_indexes = await self._coll.index_information()
        failed: set[str] = set()
        missing = [name for name in indexes if name not in current_indexes]
        for name in current_indexes:
            if name in indexes or name in default_indexes:
                continue
            if drop_unknown or name in drop:
                try:
                    await self._coll.drop_index(name)
                except OperationFailure as e:
                    if e.code == INDEX_NOT_FOUND_ERROR_CODE:
                        # already dropped, e.g. by another process setting up the same indexes
                        logger.debug(f"index {name} was already dropped")
                        continue
                    logger.exception(f"failed to drop index {name}")
                    failed.add(name)
                except Exception as e:
                    # no missing index has been created yet
                    raise IndexSetupError(f"dropping index {name} failed: {e}", failed=failed | set(missing)) from e
        for i, name in enumerate(missing):
            # copy so that a shared (module level) indexes definition is not mutated
            index_params = dict(indexes[name])
            index_params.pop("required", None)  # marker for ensure_indexes callers, not an index option
            key = index_params.pop("key")
            index_params["name"] = name
            try:
                await self._coll.create_index(key, **index_params)
            except OperationFailure:
                logger.exception(f"failed to create index {name}")
                failed.add(name)
            except Exception as e:
                # this index and the ones not yet created are missing
                raise IndexSetupError(
                    f"creating index {name} failed: {e}", failed=failed | set(missing[i:]), drops_completed=True
                ) from e
        return failed


def required_index_names(indexes: Mapping[str, Mapping[str, Any]]) -> frozenset[str]:
    """Names of the indexes marked with "required": True, see ensure_indexes"""
    return frozenset(name for name, spec in indexes.items() if spec.get("required"))


INDEX_RETRY_INTERVAL = 60.0  # seconds before a setup that reported failed optional index operations is retried
# seconds before a setup that raised (e.g. Mongo unavailable) or failed a required index is retried, short as the
# store is unusable meanwhile and the cause is often transient (e.g. a replica set step-down)
INDEX_ERROR_RETRY_INTERVAL = 5.0
# seconds before a successful setup is run again, to recreate dropped indexes: short, so that required indexes dropped
# by an old instance during a rolling deploy are recreated within a minute
INDEX_RECHECK_INTERVAL = 60.0


class MongoUnavailable(AutoReconnect):
    """
    Raised instead of repeating a recent index setup connectivity error.

    It is an AutoReconnect subclass, so handlers that map AutoReconnect to 503 (e.g. map_mongo_unavailable in
    routers/saml2_sp.py) treat it as a connectivity error. Other endpoints return 500 for it.
    """


# Index setup state per motor client, database, collection and set of index names. The client part of the key is
# id(client): motor/pymongo clients hash and compare by value (seeds and options), so two distinct clients for the
# same uri are equal and a WeakSet/WeakKeyDictionary would merge them. Entries are removed when the client is garbage
# collected, and the stored weak reference is checked, so a reused id can not match a dead client.
# The lock is created lazily inside the running loop (a motor client is bound to one loop) so it is never bound to
# another loop than the one using the client.
@dataclass
class IndexState:
    client_ref: weakref.ref[AsyncIOMotorClient]
    lock: asyncio.Lock | None = None
    indexed: bool = False  # True if the last setup succeeded without any failed index operation
    last_good: bool = False  # True if callers may use the store: the last completed setup had no required failure
    drops_done: bool = False  # True once a setup with drop_unknown got through its drops of unknown indexes
    pending_drops: frozenset[str] = frozenset()  # stale indexes whose drop failed, retried until dropped
    next_setup_at: float = 0.0  # time.monotonic() value before which setup is not run again
    required_failed: frozenset[str] = frozenset()  # required indexes that failed in the last setup
    error: str | None = None  # message of the exception raised by the last setup, while the store is not good
    error_is_connectivity: bool = False  # True if error came from an AutoReconnect (replayed as MongoUnavailable)


type IndexStateKey = tuple[int, str, str, frozenset[str]]

_index_states: dict[IndexStateKey, IndexState] = {}
# ids of the clients that already have a finalizer removing their index states
_finalized_clients: set[int] = set()


def get_index_state(db: BaseDB, indexes: Mapping[str, Any]) -> IndexState:
    client = db._conn
    client_id = id(client)
    key: IndexStateKey = (client_id, db._db_name, db._coll_name, frozenset(indexes))
    state = _index_states.get(key)
    if state is None or state.client_ref() is not client:
        state = IndexState(client_ref=weakref.ref(client))
        _index_states[key] = state
    if client_id not in _finalized_clients:
        # only the id is passed, so the finalizer does not keep any state alive
        _finalized_clients.add(client_id)
        weakref.finalize(client, _forget_client_index_states, client_id)
    return state


def _forget_client_index_states(client_id: int) -> None:
    _finalized_clients.discard(client_id)
    for key in [key for key in _index_states if key[0] == client_id]:
        _index_states.pop(key, None)


def clear_index_states() -> None:
    """Forget all index setup state, so that the next request runs the setup again. For tests."""
    _index_states.clear()


def _raise_for_index_state(db: BaseDB, state: IndexState) -> None:
    if state.last_good:
        return
    if state.error is not None:
        message = f"index setup for {db._coll_name} failed: {state.error}"
        if state.required_failed:
            message += f", required indexes not set up: {', '.join(sorted(state.required_failed))}"
        if state.error_is_connectivity:
            raise MongoUnavailable(message)
        raise RuntimeError(message)
    if state.required_failed:
        raise RuntimeError(
            f"could not set up required {db._coll_name} indexes: {', '.join(sorted(state.required_failed))}"
        )


def _record_setup_error(db: BaseDB, state: IndexState, error: Exception, required_failed: frozenset[str]) -> None:
    """
    Record an exception raised by the index setup and set the error back-off.

    A store that was good stays in use, unless the setup stopped with a required index failed or missing.
    """
    state.next_setup_at = time.monotonic() + INDEX_ERROR_RETRY_INTERVAL
    state.indexed = False
    if state.last_good and not required_failed:
        logger.error(
            f"{db!s} index recheck failed, still using the store, retrying in {INDEX_ERROR_RETRY_INTERVAL} s",
            exc_info=error,
        )
        return
    if required_failed:
        logger.error(
            f"{db!s} index setup failed with required indexes not set up: {', '.join(sorted(required_failed))}, "
            f"retrying in {INDEX_ERROR_RETRY_INTERVAL} s",
            exc_info=error,
        )
    else:
        logger.warning(f"{db!s} index setup failed, retrying in {INDEX_ERROR_RETRY_INTERVAL} s: {error!r}")
    # fail closed: callers must not use a store that is missing a required index
    state.last_good = False
    # only connectivity errors are replayed as MongoUnavailable, anything else (e.g. not authorized) is not
    state.error = str(error)
    state.error_is_connectivity = isinstance(error, AutoReconnect)
    state.required_failed = required_failed


async def ensure_indexes(
    db: BaseDB,
    indexes: dict[str, Any],
    required: frozenset[str],
    before_setup: Callable[[], Awaitable[None]] | None = None,
) -> None:
    """
    Set up the indexes of db, at most once per INDEX_RECHECK_INTERVAL per client, collection and index names.

    - A setup with only optional failures is logged and retried after INDEX_RETRY_INTERVAL, the call succeeds.
    - A setup where a required index failed raises RuntimeError, and so does every call until it is retried after
      INDEX_ERROR_RETRY_INTERVAL. A failed drop of a stale index is only required if its name is in required.
    - An exception from the setup is raised, and every call until the setup is retried after
      INDEX_ERROR_RETRY_INTERVAL raises again without touching Mongo, so that requests do not queue behind the lock
      each waiting for a timeout: MongoUnavailable for a connectivity error (AutoReconnect), RuntimeError otherwise.
    - Once a setup succeeded, a later recheck that raises or fails only optional indexes is logged and the store keeps
      being used. Only a recheck where a required index failed, or raised while a required index was failed or still
      missing (IndexSetupError.failed), makes callers fail again. While such a store is being rechecked other callers
      do not wait for the recheck.
    - Indexes not in indexes are only dropped until a setup got through dropping them, later setups only create
      missing indexes. Stale indexes whose drop failed are kept in pending_drops and only their drops are retried,
      after INDEX_RETRY_INTERVAL, until they are gone.

    :param before_setup: called before every setup run, also rechecks, e.g. to migrate documents that instances
        running older code may still write. An exception from it is handled as an exception from the setup.
    """
    state = get_index_state(db, indexes)
    if time.monotonic() < state.next_setup_at:
        _raise_for_index_state(db, state)
        return
    if state.lock is None:
        state.lock = asyncio.Lock()
    if state.last_good and state.lock.locked():
        # another request is rechecking a working store, use it meanwhile
        return
    async with state.lock:
        if time.monotonic() < state.next_setup_at:
            # another request ran the setup while this one waited for the lock
            _raise_for_index_state(db, state)
            return
        setup_error: Exception | None = None
        setup_failed: set[str] = set()
        drop_unknown = not state.drops_done
        try:
            if before_setup is not None:
                await before_setup()
            # Rechecks must not drop unknown indexes: during a rolling deploy of an index rename the old and new
            # instances would otherwise drop each other's indexes every recheck interval. Only the stale indexes
            # whose drop failed in the first pass are dropped again.
            failed = await db.setup_indexes(indexes=indexes, drop_unknown=drop_unknown, drop=state.pending_drops)
        except IndexSetupError as e:
            # the original exception is raised, so that e.g. an AutoReconnect is still mapped to 503
            setup_error = e.__cause__ if isinstance(e.__cause__, Exception) else e
            setup_failed = e.failed
            if e.drops_completed:
                # the drop loop finished before the create failed, so the failed drops in e.failed are complete
                state.drops_done = True
                state.pending_drops = frozenset(name for name in e.failed if name not in indexes)
        except Exception as e:
            setup_error = e
        if setup_error is not None:
            # raised outside the except block, so the original exception does not get the IndexSetupError as context
            _record_setup_error(db, state, setup_error, frozenset(setup_failed & required))
            if state.last_good:
                return
            raise setup_error
        state.error = None
        state.error_is_connectivity = False
        state.required_failed = frozenset(failed & required)
        state.indexed = not failed
        state.last_good = not state.required_failed
        state.drops_done = True
        # only drops fail for names not in indexes, as creates are only made for names in indexes
        state.pending_drops = frozenset(name for name in failed if name not in indexes)
        # a failed required index makes the store unusable, retry soon as the cause is often transient
        if state.required_failed:
            retry_in = INDEX_ERROR_RETRY_INTERVAL
        elif failed:
            retry_in = INDEX_RETRY_INTERVAL
        else:
            retry_in = INDEX_RECHECK_INTERVAL
        state.next_setup_at = time.monotonic() + retry_in
        # the failed operations are already logged by setup_indexes
        if state.pending_drops:
            logger.warning(
                f"{db!s} stale indexes not dropped yet: {', '.join(sorted(state.pending_drops))}, "
                f"retrying the drop in {retry_in} s"
            )
        failed_creates = failed - state.pending_drops
        if failed_creates:
            logger.warning(
                f"{db!s} index setup failed for {', '.join(sorted(failed_creates))}, retrying in {retry_in} s"
            )
        # fail closed: the caller must not use a store that is missing a required index
        _raise_for_index_state(db, state)
