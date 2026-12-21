# secator/query/__init__.py

from typing import List, Dict, Any, Optional

from secator.query._base import QueryBackend
from secator.query.api import ApiBackend
from secator.query.mongodb import MongoDBBackend
from secator.query.json import JsonBackend
from secator.query.sqlite import SqliteBackend


__all__ = ['QueryEngine', 'QueryBackend', 'ApiBackend', 'MongoDBBackend', 'JsonBackend', 'SqliteBackend']


class QueryEngine:
    """Query engine with pluggable backends."""

    # Drivers that have a query backend, keyed by driver name. 'local' is the
    # filesystem (JSON) backend.
    BACKENDS = {
        'api': ApiBackend,
        'mongodb': MongoDBBackend,
        'sqlite': SqliteBackend,
        'local': JsonBackend,
    }

    def __init__(self, workspace_id: str, context: dict = None, all_workspaces: bool = False):
        """``all_workspaces``: read every workspace the backend can reach, not only ``workspace_id``.
        A read-only engine: updates, note writes and internal reads raise ``PermissionError``. Only
        this explicit argument turns it on (never the context), for the ai task's --all-workspaces."""
        self.workspace_id = workspace_id
        self.context = context or {}
        self.all_workspaces = bool(all_workspaces)
        self.backend = self._select_backend()

    @classmethod
    def resolve_backend(cls, driver: str = None) -> str:
        """Resolve the effective query backend driver name.

        Uses the passed --driver if it corresponds to an available backend, else the
        first driver in CONFIG.drivers.defaults that does, else 'local'.
        """
        from secator.config import CONFIG
        if driver in cls.BACKENDS:
            return driver
        for d in CONFIG.drivers.defaults:
            if d in cls.BACKENDS:
                return d
        return 'local'

    @classmethod
    def resolve_backend_from_drivers(cls, drivers) -> str:
        """Resolve the backend name from a drivers list, honouring driver order
        (local persistence drivers before the remote api store), defaulting to 'local'."""
        from secator.loader import order_drivers
        ordered = order_drivers(drivers or [])
        return next((d for d in ordered if d in cls.BACKENDS), 'local')

    def _select_backend(self) -> QueryBackend:
        """Select the backend from the context drivers (highest-priority backend),
        defaulting to the local (JSON) backend."""
        drivers = self.context.get('drivers', [])
        backend_name = self.resolve_backend_from_drivers(drivers)
        if backend_name == 'local':
            # The JSON backend reads from the workspace_name directory (reports are
            # saved by name), not the workspace id.
            workspace_name = self.context.get('workspace_name', self.workspace_id)
            return JsonBackend(workspace_name, context=self.context, all_workspaces=self.all_workspaces)
        return self.BACKENDS[backend_name](self.workspace_id, context=self.context, all_workspaces=self.all_workspaces)

    def search(self, query: dict, limit: int = 0, dedupe: bool = False,
               exclude_fields: List[str] = None, scope_only: bool = False,
               offset: int = 0, include_internal: bool = False) -> List[Dict[str, Any]]:
        """Search for findings matching query.

        ``scope_only`` keeps only the workspace scope of the base query and drops the
        display filters (``is_false_positive``/``_tagged``) — use it for a targeted
        by-uuid read that must reach a finding regardless of its display state (e.g.
        re-fetching a finding right after marking it a false positive, which the normal
        ``is_false_positive:{$ne:True}`` base filter would otherwise hide).

        ``offset`` skips the first N matching results (pagination); pair with ``limit``
        to page through large result sets.

        Internal ai docs (the sensitive-data placeholder map) are never returned unless
        ``include_internal=True`` (reserved for the run's own restore and
        ``ai --show-map``).
        """
        from secator.utils import debug, remove_duplicates
        debug(f'search via {self.backend.name} backend', sub='query', obj=query)
        kwargs = dict(scope_only=scope_only, include_internal=include_internal)
        if not (dedupe and limit):
            results = self.backend.search(query, limit, exclude_fields, offset=offset, **kwargs)
            return remove_duplicates(results) if dedupe else results
        # Deduplicated + limited: `limit` counts unique findings. The store holds raw rows (duplicates
        # included until a dedup pass tags them), so a single raw `limit` page can come back with fewer
        # unique findings than exist — keep paging raw rows until `limit` unique ones are collected.
        raw, unique = [], []
        page_offset = offset
        while len(unique) < limit:
            page = self.backend.search(query, limit, exclude_fields, offset=page_offset, **kwargs)
            raw.extend(page)
            unique = remove_duplicates(raw)
            if len(page) < limit:
                break
            page_offset += len(page)
        return unique[:limit]

    def iterate(self, query: dict, batch_size: int = 1000):
        """Stream findings matching query in batches (never materializes all N)."""
        yield from self.backend.iterate(query, batch_size)

    def count(self, query: dict) -> int:
        """Count findings matching query."""
        return self.backend.count(query)

    def update(self, query: dict, update: dict) -> int:
        """Update records matching query."""
        return self.backend.update(query, update)

    def create_note(self, note: dict) -> int:
        """Persist a note via the active backend (mongodb/sqlite/json write locally,
        the api driver POSTs to the notes endpoint). Returns 1 on success, 0 otherwise."""
        return self.backend.create_note(note)

    def list_notes(self) -> Optional[List[Dict[str, Any]]]:
        """List the workspace notes via the active backend (None when it cannot list them)."""
        return self.backend.list_notes()

    def list_workspaces(self) -> List[Dict[str, Any]]:
        """List all workspaces via the active backend."""
        return self.backend.list_workspaces()

    def get_workspace(self, workspace_id: str) -> Dict[str, Any]:
        """Get info for a specific workspace via the active backend."""
        return self.backend.get_workspace(workspace_id)

    def list_runners(
        self, workspace_id: str = None, runner_type: str = None, has_parent: Optional[bool] = None,
        order: str = 'asc'
    ) -> List[Dict[str, Any]]:
        """List runners (tasks/workflows/scans) via the active backend.

        has_parent: filter on the runner's parent relationship. None lists all runners,
        False lists only outermost (root) runners, True lists only nested children.
        order: 'asc' (default) = oldest first, most recent last; 'desc' = most recent first.
        Raises ValueError on an unknown order.
        """
        from secator.query._base import validate_runner_order
        validate_runner_order(order)
        return self.backend.list_runners(
            workspace_id=workspace_id, runner_type=runner_type, has_parent=has_parent, order=order
        )

    def get_runner(self, runner_id: str, runner_type: str) -> Optional[Dict[str, Any]]:
        """Get a single runner by ID via the active backend.

        runner_id: the backend runner id. runner_type: singular type (task/workflow/scan).
        """
        return self.backend.get_runner(runner_id, runner_type=runner_type)
