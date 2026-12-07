from secator.query import QueryEngine
from secator.query._stream import StreamView


class ResultStore:
	"""The runner's result read-model.

	Owns ``view()``: the run-scoped :class:`StreamView` that every result property
	(``results`` / ``findings`` / ``targets`` / ...) reads from. Holds only a back-reference to
	the runner, so it carries no state of its own to pickle and can be rebuilt on demand (see
	``Runner._view``). The in-memory write-side mirrors a leaf runner keeps (``uuids``, counts,
	own errors) stay plain attributes on the runner so the pickle shape is unchanged across
	releases — matching the "tolerant defaults, no pickle overrides" rule for runner state.

	A later step attaches an in-flight overlay here so the read-model stays current while
	persistence drivers drain asynchronously; until then this is purely the store read-model.
	"""
	def __init__(self, runner):
		self._runner = runner

	def view(self, _type=None):
		"""Return a StreamView of the runner's own results, scoped by its ``{type}_id`` and
		optionally filtered to one or more output types. Backs every result property."""
		r = self._runner
		names = None if _type is None else (_type if isinstance(_type, list) else [_type])
		context = {**r.context, 'workspace_name': r.workspace_name}
		# Hot path: scope to this runner's own report.json (fan-in already re-tags every descendant
		# finding under its {type}_id); scanning the whole workspace per-access blocked the gevent
		# hub (~100x slower). `report show` / cross-run aggregation keeps the full scan (no report_dir).
		context['report_dir'] = str(r.reports_folder)
		engine = QueryEngine(r.context.get('workspace_id'), context=context)
		query = {f'_context.{r.config.type}_id': r.context.get(f'{r.config.type}_id')}
		if names is not None:
			query['_type'] = {'$in': names} if isinstance(_type, list) else _type
		return StreamView(engine, query)
