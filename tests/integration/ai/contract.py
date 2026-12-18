"""Recorder for the ai task document-stream goldens (see test_ai_contract.py).

A scenario runs the task against the scripted model, then :func:`snapshot` turns what the run
yielded, what the store holds and what the model was sent into a normalised, deterministic
structure. :class:`Golden` writes it to ``tests/fixtures/ai_contract/<name>.json`` when
``SECATOR_TEST_UPDATE_GOLDENS=1`` and compares against that file otherwise.
"""
import json
import os
import platform
import re
import threading
import time
from pathlib import Path

from secator.ai.tools.base import USAGE_COUNTERS
from tests.integration.ai.conftest import store_for
from tests.integration.ai.scripted import parse_tool_result

UPDATE = os.environ.get('SECATOR_TEST_UPDATE_GOLDENS') == '1'
GOLDEN_DIR = Path(__file__).resolve().parents[2] / 'fixtures' / 'ai_contract'

# Every scripted model call reports the same usage (scripted.Turn defaults).
PROMPT_TOKENS, COMPLETION_TOKENS, COST = 1000, 50, 0.001
TOKENS = PROMPT_TOKENS + COMPLETION_TOKENS
USAGE_KEYS = ('ai_tokens', 'ai_prompt_tokens', 'ai_completion_tokens', 'ai_cost')

# Context keys clients read (besides every ai_* key).
CONTEXT_KEYS = {
	'session_id', 'session_name', 'subagent', 'parent_session_id', 'workspace_id', 'drivers', 'celery_id', 'kind',
	'tool_call_id', 'tool_call_name', 'task_id', 'workflow_id', 'scan_id',
}
# extra_data values that change from run to run: only their presence and type are pinned.
VOLATILE_EXTRA = {
	'tokens', 'prompt_tokens', 'completion_tokens', 'cost', 'context_window', 'by_role', 'usage', 'runner_id',
	'prompt_uuid', 'turn_uuid', 'claim', 'subagent_session_id', 'pii_map', 'hash_map',
}
WORDED_DURATIONS = {'elapsed_human'}  # "a moment", "a second": depends on how long a child ran
SKIPPED_TYPES = {'stat', 'progress', 'state'}  # timing-dependent execution metadata
EXEC_TYPES = {'info', 'warning', 'error', 'target'}  # yielded, not part of the stored stream
FINDING_FIELDS = (
	'name', 'url', 'matched_at', 'host', 'ip', 'port', 'status_code', 'title', 'severity', 'status',
	'is_false_positive', 'provider', 'id', 'match', 'product', 'version',
)

LONG_TEXT, LONG_HEAD, LONG_TAIL = 1500, 400, 200

_SUBS = [
	(re.compile(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b'), '<UUID>'),
	(re.compile(r'\b[0-9a-f]{24}\b'), '<OID>'),
	(re.compile(r'\b\d{4}-\d\d-\d\d([T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?)?'), '<DATE>'),
	(re.compile(r'\b1[6-9]\d{8}(\.\d+)?\b'), '<TS>'),
	(re.compile(r'\b(tasks|workflows|scans)/\d+\b'), r'\1/<N>'),
	(re.compile(r'\b\d+\.\d+ ?(s|seconds|ms)\b'), r'<DUR>\1'),
	(re.compile(r'(\bbg-\d+ \[\w+, )\d+s\]'), r'\1<N>s]'),  # a background job's elapsed seconds
	(re.compile(r'\bsa-[0-9a-f]{8}\b'), 'sa-<ID>'),  # a subagent's id: from its session id
	(re.compile(r'\b\d+ -> \d+( estimated)? tokens'), r'<N> -> <N>\1 tokens'),
	(re.compile(r'trimmed to \d+ tokens'), 'trimmed to <N> tokens'),
	(re.compile(r'summary under \d+ words'), 'summary under <N> words'),
	(re.compile(r'(_token_count[\\"]*: )\d+'), r'\1<N>'),
	(re.compile(r'Python/\d+\.\d+\.\d+'), 'Python/<VER>'),
	(re.compile(r'\bpid[ =:]\d+'), 'pid=<PID>'),
	# a long numeric output (`seq`): where it is cut depends on the token budget of the run
	(re.compile(r'(?:\d+(?:\\+n|\n)){10,}\d*'), '<NUMBERS>'),
	(re.compile(r'<NUMBERS>[\\n\s]*\[TRUNCATED\]'), '<NUMBERS>\n[TRUNCATED]'),
]


class Normalizer:
	"""Replace what changes between two runs of a scenario (ports, ids, dates, temp paths)."""

	def __init__(self, lab, extra=()):
		from secator.config import CONFIG
		root = str(Path(CONFIG.dirs.reports).parent)
		self.literals = [
			(root, '<TMP>'), (os.path.realpath(root), '<TMP>'),
			(str(Path.home()), '<HOME>'),
			(str(lab.port2), '<PORT2>'), (str(lab.port), '<PORT>'),
			(platform.python_version(), '<PYTHON>'),  # the lab server names the interpreter that runs it
			*extra,
		]

	def text(self, value):
		if not isinstance(value, str):
			return value
		for literal, placeholder in self.literals:
			value = value.replace(literal, placeholder)
		for regex, placeholder in _SUBS:
			value = regex.sub(placeholder, value)
		if len(value) > LONG_TEXT:  # where a long output is cut depends on the token budget of the run
			value = f'{value[:LONG_HEAD]} …<cut>… {value[-LONG_TAIL:]}'
		return value

	def deep(self, value):
		if isinstance(value, dict):
			return {self.text(k): '<str>' if k in WORDED_DURATIONS and v else self.deep(v)
			        for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
		if isinstance(value, (list, tuple)):
			return [self.deep(v) for v in value]
		if isinstance(value, (int, float)) and not isinstance(value, bool) and 1.6e9 < value < 2e9:
			return '<TS>'
		if isinstance(value, float):
			return round(value, 6)
		return self.text(value)

	# -- messages -------------------------------------------------------------
	def tool_content(self, content):
		"""A tool result: runner results reduced to their identity, the rest normalised text."""
		data = parse_tool_result(content)
		if not isinstance(data, dict) or not isinstance(data.get('results'), list):
			return self.text(content)
		reduced = dict(data)
		reduced['results'] = [self.result(r) for r in data['results']]
		tail = (content or '').split('</workspace_data>', 1)
		return {
			'json': self.deep(reduced),
			'wrapped': '<workspace_data>' in (content or ''),
			'tail': self.text(tail[1].strip()) if len(tail) == 2 else '',
		}

	def result(self, item):
		"""One runner result inside a tool result (or a stored finding)."""
		if not isinstance(item, dict) or '_type' not in item:
			return self.deep(item)
		if item['_type'] == 'ai':
			return {'_type': 'ai', 'ai_type': item.get('ai_type'), 'content': self.text(item.get('content'))}
		out = {'_type': item['_type']}
		fields = ('message',) if item['_type'] in ('info', 'warning', 'error') else FINDING_FIELDS
		out.update({k: self.deep(item[k]) for k in fields if item.get(k) not in (None, '', [], {})})
		return out

	def message(self, msg):
		if not msg:
			return None
		out = {'role': msg.get('role')}
		if msg.get('tool_calls'):
			out['tool_calls'] = [tc['function']['name'] for tc in msg['tool_calls']]
		if msg.get('name'):
			out['name'] = msg['name']
		if 'tool_call_id' in msg:
			out['tool_call_id'] = self.text(msg['tool_call_id'])
		content = msg.get('content')
		if msg.get('role') == 'tool':
			out['content'] = self.tool_content(content)
		elif msg.get('role') == 'user':
			out['content'] = self.user_content(content)
		elif content is not None:
			out['content'] = self.text(content)
		extra = sorted(k for k in msg if k not in ('role', 'tool_calls', 'name', 'tool_call_id', 'content')
		               and not k.startswith('_token'))
		if extra:
			out['other_keys'] = extra
		return out

	def user_content(self, content):
		"""A user message; the loop's own "continue" envelope is cut to its head (prompt text)."""
		try:
			data = json.loads(content)
		except (TypeError, ValueError):
			return self.text(content)
		if isinstance(data, dict) and set(data) == {'iteration', 'max', 'instruction'}:
			return {'continue': {**data, 'instruction': self.text(data['instruction'][:40])}}
		return self.text(content)

	# -- items ----------------------------------------------------------------
	def item(self, item, base=()):
		"""One yielded item or stored doc (a dict), reduced to what a client reads.

		``context`` lists its contract context keys relative to ``base`` (the run's own):
		``+key`` it has on top, ``-key`` it lacks."""
		_type = item.get('_type')
		context = item.get('_context') or {}
		out = {'_type': _type}
		if _type == 'ai':
			out['ai_type'] = item.get('ai_type')
			out['status'] = item.get('status') or ''
			out['content'] = self.text(item.get('content'))
			for key in ('mode', 'model', 'answer', 'choices'):
				if item.get(key):
					out[key] = self.deep(item[key])
			for key in ('summary', 'multiple'):
				if item.get(key):
					out[key] = True
			extra = item.get('extra_data') or {}
			out['extra_data'] = {
				k: (f'<{type(v).__name__}>' if k in VOLATILE_EXTRA and v is not None else self.deep(v))
				for k, v in sorted(extra.items())}
			out['message'] = self.message(item.get('message'))
			for key in ('switch_mode',):  # written by clients on steer / answer docs
				if key in item:
					out[key] = item[key]
		elif _type in ('info', 'warning', 'error'):
			out['message'] = self.text(item.get('message'))
		elif _type == 'target':
			out['name'] = self.text(item.get('name'))
		else:
			out.update(self.result(item))
		keys = set(context_keys(context))
		out['context'] = ' '.join([f'+{k}' for k in sorted(keys - set(base))] + [f'-{k}' for k in sorted(set(base) - keys)])
		for key in ('subagent', 'tool_call_name', 'kind'):
			if context.get(key):
				out[f'context.{key}'] = self.text(context[key])
		return out


def context_keys(context):
	return sorted(k for k in context if k.startswith('ai_') or k in CONTEXT_KEYS)


def _as_dict(item):
	return item if isinstance(item, dict) else item.toDict()


def _in_call_order(items):
	"""Group the items of a batch by tool call (threads interleave them), in the order of the
	calls of the response that made them. A single-call turn is left as it is."""
	out, order, batch = [], {}, []

	def flush():
		batch.sort(key=lambda pair: pair[0])
		out.extend(item for _, item in batch)
		batch.clear()

	last = 0
	for item in items:
		message = item.get('message') if item.get('_type') == 'ai' else None
		message = message or {}
		calls = message.get('tool_calls') if item.get('ai_type') == 'response' else None
		tc_id = (item.get('_context') or {}).get('tool_call_id') or message.get('tool_call_id')
		if calls is not None or item.get('ai_type') == 'prompt' or (tc_id is None and not order):
			flush()
			order = {tc['id']: n for n, tc in enumerate(calls or [])} if calls and len(calls) > 1 else {}
			out.append(item)
			continue
		last = order.get(tc_id, last)
		batch.append((last, item))
	flush()
	return out


def workspace_docs(context):
	"""Every doc the run's drivers stored for the workspace, oldest first."""
	docs = store_for(context).search({}, scope_only=True, include_internal=True)
	docs = [d for d in docs if d.get('_type') not in SKIPPED_TYPES | EXEC_TYPES]
	return sorted(docs, key=lambda d: d.get('_timestamp') or 0)


def _label(item):
	return item.get('ai_type') if item.get('_type') == 'ai' else item.get('_type')


def _uncut(message, previous):
	"""The earlier user message that ``message`` is a trimmed copy of, else ``message``.

	Whether the trim shortens a short message (``head..tail``) depends on the token count of the
	system prompt, which holds machine paths: the cut itself is not recorded."""
	content = message.get('content')
	if message.get('role') != 'user' or not isinstance(content, str) or '..' not in content:
		return message
	head, _, tail = content.partition('..')
	for old in previous:
		text = old.get('content')
		if old.get('role') == 'user' and isinstance(text, str) and text.startswith(head) and text.endswith(tail):
			return old
	return message


class _NoExtraTools:
	def extra_tools(self):
		return []


def mode_tools(subagent=False):
	"""``{mode: sorted tool names}`` a run (a subagent: of a pinned mode) offers in each mode, from the code."""
	from secator.ai.mode import build_tool_schemas
	from secator.ai.prompts import MODES
	return {mode: sorted(s['function']['name'] for s in build_tool_schemas(
		mode, is_subagent=subagent, backend=_NoExtraTools(), mode_is_auto=not subagent)) for mode in MODES}


def _toolsets():
	"""The tool lists a request is recorded against (see test_mode_tools): each mode's, then a subagent's."""
	return {**mode_tools(), **{f'{mode} subagent': names for mode, names in mode_tools(subagent=True).items()}}


def _toolset(names, toolsets):
	"""A request's tools as the closest tool list (the first on a tie) plus and minus a few: a tool added to a mode
	changes no golden."""
	name = min(toolsets, key=lambda n: len(set(names) ^ set(toolsets[n])))
	added, removed = sorted(set(names) - set(toolsets[name])), sorted(set(toolsets[name]) - set(names))
	return {'as': name, **({'+': added} if added else {}), **({'-': removed} if removed else {})}


def _requests(norm, requests, tool_results):
	"""What each model request added to the conversation (per scenario tag), and its tools.

	A tool message identical to the ``tool_result`` item of its call is not repeated."""
	out = {}
	seen, tools, toolsets = {}, {}, _toolsets()
	for req in requests:
		entry = {'roles': ''.join((m.get('role') or '?')[0] for m in req.messages)}
		previous = [] if req.side else seen.get(req.tag, [])
		kept = 0
		while kept < min(len(previous), len(req.messages)) and previous[kept] == req.messages[kept]:
			kept += 1
		if kept < len(previous):  # trimmed, compacted or restored: the history was rewritten from there
			entry['rewritten_from'] = kept
		entry['new'] = [norm.message(_uncut(m, previous)) for m in req.messages[kept:] if m.get('role') != 'system']
		for message in entry['new']:
			if message['role'] == 'tool' and tool_results.get(message.get('tool_call_id')) == message.get('content'):
				message['content'] = '= tool_result item'
		if not req.side:
			seen[req.tag] = req.messages
		if not req.side and tools.get(req.tag) != req.tools:
			entry['tools'] = _toolset(req.tools, toolsets)
			tools[req.tag] = req.tools
		if req.side:
			entry['side'] = True
		entry['reply'] = {'content': norm.text(req.reply['content']), 'calls': [c['name'] for c in req.reply['calls']]} \
			if req.reply else None
		out.setdefault(req.tag, []).append(entry)
	return out


def snapshot(run, model, lab, start, unbilled=0, uncosted=0, child_tags=(), extra_literals=()):
	"""The normalised record of one run: items, stored docs, model requests, usage.

	``start`` is ``time.monotonic()`` taken before the run; ``unbilled`` is the number of
	scripted model calls that raised (nothing to bill), ``uncosted`` the number of declined calls
	(billed tokens, no cost); ``child_tags`` are the scenario tags of
	the subagents it spawned. Asserts the billing invariant: the
	usage totals on the run context are the sum of every answered model call, and each such call
	has one record: its ``response`` doc, or a ``usage`` doc when it has none.
	"""
	norm = Normalizer(lab, extra=extra_literals)
	context = run.task.context
	items = _in_call_order([_as_dict(i) for i in run.items if getattr(i, '_type', None) not in SKIPPED_TYPES])
	base = context_keys(context)
	docs = workspace_docs(context)
	stored = {d.get('_uuid'): d for d in docs}
	records, yielded_uuids, tool_results = [], set(), {}
	for item in items:
		record = norm.item(item, base)
		if item.get('ai_type') == 'tool_result' and record['message']:
			tool_results[record['message'].get('tool_call_id')] = record['message'].get('content')
		doc = stored.get(item.get('_uuid')) if item.get('_uuid') else None
		if doc is None:
			record['stored'] = 'no'
		else:
			yielded_uuids.add(item['_uuid'])
			as_stored = norm.item(doc, base)
			diff = {k: v for k, v in as_stored.items() if record.get(k) != v}
			diff.update({k: None for k in record if k not in as_stored})
			record['stored'] = diff or 'yes'
		records.append(record)
	stored_only = [norm.item(d, base) for u, d in stored.items() if u not in yielded_uuids]

	requests = [r for r in model.requests if r.t >= start]
	answered = len(requests) - unbilled
	usage = {k: context.get(k) for k in USAGE_KEYS}
	usage['ai_cost'] = round(usage['ai_cost'] or 0, 6)
	session = context.get('session_id')
	own = [r for r in requests if r.tag not in child_tags]
	record = {
		'status': run.status,
		'items': records,
		'stored_only': stored_only,
		# what a store reader sees: the docs by timestamp (batches grouped by call)
		'stored_order': [_label(d) for d in _in_call_order(docs)],
		'requests': _requests(norm, requests, tool_results),
		'usage': {**usage, 'model_calls': len(requests), 'unbilled_calls': unbilled, 'uncosted_calls': uncosted},
		'context_keys': ' '.join(base),
	}
	# Billing invariant (parent run; a subagent accounts its own calls on its own context).
	child_calls = len(requests) - len(own)
	billed = answered - child_calls
	assert usage['ai_tokens'] == TOKENS * billed, (usage, billed, child_calls)
	assert usage['ai_prompt_tokens'] == PROMPT_TOKENS * billed, usage
	assert usage['ai_completion_tokens'] == COMPLETION_TOKENS * billed, usage
	assert usage['ai_cost'] == round(COST * (billed - uncosted), 6), usage
	records = [i for i in items if i.get('ai_type') in ('response', 'usage') and 'tokens' in (i.get('extra_data') or {})
	           and (i.get('_context') or {}).get('session_id') == session]
	# a reply retried with more output room carries the tokens of both calls
	assert all(r['extra_data']['tokens'] % TOKENS == 0 for r in records), [r['extra_data'] for r in records]
	assert sum(r['extra_data']['tokens'] // TOKENS for r in records) == billed, (billed, len(records))
	for key, context_key, _ in USAGE_COUNTERS:
		assert round(sum(r['extra_data'][key] or 0 for r in records), 6) == round(context[context_key] or 0, 6), key
	record['usage']['response_docs'] = sum(r['ai_type'] == 'response' for r in records)
	record['usage']['other_billed_calls'] = sum(r['ai_type'] == 'usage' for r in records)
	record['usage']['subagent_calls'] = child_calls
	return record


class Golden:
	"""Collects the records of a scenario and checks them against its golden file."""

	def __init__(self, name):
		self.name = name
		self.path = GOLDEN_DIR / f'{name}.json'
		self.data = {}

	def add(self, label, record):
		assert label not in self.data, label
		self.data[label] = record

	def check(self):
		text = json.dumps(self.data, indent=1, sort_keys=True, ensure_ascii=False) + '\n'
		if UPDATE:
			GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
			self.path.write_text(text)
			return
		assert self.path.exists(), f'{self.path} is missing: record it with SECATOR_TEST_UPDATE_GOLDENS=1'
		expected = self.path.read_text()
		if expected != text:
			import difflib
			diff = '\n'.join(list(difflib.unified_diff(
				expected.splitlines(), text.splitlines(), 'golden', 'actual', lineterm='', n=3))[:300])
			raise AssertionError(f'{self.name}: the document stream changed (golden vs actual):\n{diff}')


class RemoteActor:
	"""A scripted client of a remote-interactive run: answers prompts and writes steers to the store.

	``steps`` run in order in a polling thread; each is a callable ``step(actor) -> bool`` that
	returns True once it acted (see :func:`answer`, :func:`steer`). A prompt no step answers
	stays pending until the run gives up on it.
	"""

	def __init__(self, mongo, context, steps):
		self.findings = mongo.main.findings
		self.context = dict(context)
		self.session_id = context['session_id']
		self.steps = list(steps)
		self.done = []
		self.handled = set()
		self._stop = threading.Event()
		self._thread = threading.Thread(target=self._loop, daemon=True)

	def __enter__(self):
		self._thread.start()
		return self

	def __exit__(self, *exc):
		self._stop.set()
		self._thread.join(5)

	def docs(self, **match):
		query = {'_type': 'ai', '_context.session_id': self.session_id, **match}
		return sorted(self.findings.find(query), key=lambda d: d.get('_timestamp') or 0)

	def _loop(self):
		while self.steps and not self._stop.is_set():
			try:
				if self.steps[0](self):
					self.done.append(self.steps.pop(0))
					continue
			except Exception as e:  # noqa: BLE001 - keep polling; the scenario asserts on outcomes
				print(f'[actor] {type(e).__name__}: {e}')
			self._stop.wait(0.05)


def answer(ai_type, value, switch_mode=None, content=None):
	"""Step: answer the next pending prompt of ``ai_type`` (whose content holds ``content``)."""
	def step(actor):
		for doc in actor.docs(ai_type=ai_type, status='pending'):
			if doc['_uuid'] in actor.handled or (content and content not in (doc.get('content') or '')):
				continue
			update = {'status': 'answered', 'answer': value}
			if switch_mode:
				update['switch_mode'] = switch_mode
			actor.findings.update_one({'_id': doc['_id'], 'status': 'pending'}, {'$set': update})
			actor.handled.add(doc['_uuid'])
			return True
		return False
	return step


def steer(text, after, switch_mode=None):
	"""Step: write a steer doc once ``after(actor)`` is true (e.g. a tool card is stored)."""
	def step(actor):
		if not after(actor):
			return False
		from bson import ObjectId
		oid = ObjectId()
		doc = {
			'_id': oid, '_uuid': str(oid), '_type': 'ai', 'ai_type': 'steer', 'content': text, 'status': 'pending',
			'_timestamp': time.time(),
			'_context': {'session_id': actor.session_id, 'workspace_id': actor.context['workspace_id']},
		}
		if switch_mode:
			doc['switch_mode'] = switch_mode
		actor.findings.insert_one(doc)
		return True
	return step


def stored(settle=0.0, **match):
	"""Predicate for :func:`steer`: a doc matching ``match`` has been in the store for ``settle`` seconds."""
	return lambda actor: any(time.time() - (d.get('_timestamp') or 0) >= settle for d in actor.docs(**match))
