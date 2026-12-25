"""Session of an ai run: what it saves, what a run starts or resumes from, and the local session picker."""
import glob
import json
import os
import shutil
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from secator.ai import compat
from secator.ai.encryption import NullEncryptor
from secator.ai.history import ChatHistory, block, classify_user_message
from secator.ai.prompts import MODES, normalize_mode
from secator.config import CONFIG
from secator.output_types import Ai, Warning
from secator.rich import console
from secator.utils import debug, get_workspace_folder_name

# Written next to history.json: the session id the store docs carry. Only the json driver writes a live report.
SESSION_FILE = 'session.json'
# Written next to history.json by the TUI: the notices the run showed, never sent to the model.
EVENTS_FILE = 'events.json'
# Held across a whole save: the run's thread and a quit save the same files, and the last save must hold
# the latest state, not an older snapshot taken first and written last.
_SAVE_LOCK = threading.Lock()
# Answer of a prompt the user dismissed: it ends the turn and is never a message.
DISMISS_ANSWER = "__dismiss__"


@dataclass
class Session:
	"""What a run starts from."""
	history: ChatHistory = field(default_factory=ChatHistory)
	found: bool = False       # an earlier conversation was read
	completed: bool = False   # this delivery already ran to its end: nothing to do
	delivered: bool = False   # this delivery already recorded its prompt: it is no new turn
	mode: str = ''            # the mode the conversation was last in
	pinned: bool = False      # the user chose that mode: it is not detected again
	pii_map: dict = field(default_factory=dict)
	hash_map: dict = field(default_factory=dict)
	approvals: list = field(default_factory=list)   # (permission type, value, answer) the user allowed
	lost_jobs: list = field(default_factory=list)   # records of background jobs whose end no run recorded
	answer: str = ''          # answer given to the last prompt after its run ended: the last user turn, not stored yet


# --- saving -------------------------------------------------------------------------------------------------

def _atomic_write_json(path, obj):
	"""Write through a temp file and ``os.replace``: a kill mid-save leaves the previous file intact."""
	path = Path(path)
	path.parent.mkdir(parents=True, exist_ok=True)
	fd, tmp_path = tempfile.mkstemp(prefix=f'.{path.stem}.', suffix='.json.tmp', dir=str(path.parent))
	try:
		with os.fdopen(fd, 'w', encoding='utf-8') as f:
			json.dump(obj, f, indent=2)
			f.flush()
			os.fsync(f.fileno())
		os.replace(tmp_path, path)
	except BaseException:
		Path(tmp_path).unlink(missing_ok=True)
		raise


def save(history, reports_folder, session_id=None, events=None, name=''):
	"""Save the history, the session id its store docs carry, the session ``name`` and the ``events`` shown with it,
	to the reports folder."""
	history_path = Path(reports_folder) / 'history.json'
	try:
		with _SAVE_LOCK:
			_save(history_path, history, session_id, events, name)
	except (OSError, TypeError, ValueError) as e:
		console.print(Warning(message=f'Failed to save history: {e}'))


def _save(history_path, history, session_id, events, name):
	_atomic_write_json(history_path, history.messages)
	if events is not None:
		_atomic_write_json(history_path.parent / EVENTS_FILE, events)
	session_path = history_path.parent / SESSION_FILE
	saved = _as_dict(_read_json(session_path))
	info = {'session_id': session_id or saved.get('session_id'), 'name': name or saved.get('name')}
	info = {key: value for key, value in info.items() if value}
	if info and info != saved:
		_atomic_write_json(session_path, info)


def pii_map_update(engine, session_id, encryptor):
	"""Store the placeholder map of the session; returns the ``pii_map`` item to add when it has none yet."""
	payload = {"pii_map": dict(encryptor.pii_map), "hash_map": dict(encryptor.hash_map)}
	if engine.update({**_query(session_id), "ai_type": "pii_map"}, {"$set": {"extra_data": payload}}):
		return None
	return Ai(content="", ai_type="pii_map", extra_data=payload)


def turn_marker(celery_id, status="completed", **extra):
	"""The item that records a delivery as taken (``running``) or done, so the same delivery is not run twice."""
	return Ai(content="", ai_type="turn_completed", status=status, extra_data={"turn_uuid": celery_id, **extra})


def claim_turn(engine, session_id, celery_id, claim, emit):
	"""Record that this run took a delivery; False when another run took it first.

	The store has no insert-if-absent: the claim is written, then read back, and the oldest claim wins.
	"""
	emit(turn_marker(celery_id, "running", claim=claim))
	marker = _query(session_id, **{"ai_type": "turn_completed", "extra_data.turn_uuid": celery_id})
	won = False
	try:
		claims = sorted((d.get("_timestamp") or 0, d["extra_data"].get("claim", ""))
		                for d in engine.search({**marker, "status": "running"}))
		won = not claims or claims[0][1] == claim
	finally:
		if not won:
			_update(engine, {**marker, "extra_data.claim": claim}, status="aborted")
	return won


def release_turn(engine, session_id, celery_id, claim, completed, emit):
	"""Record how the delivery this run claimed ended. One that did not complete can be delivered again."""
	marker = _query(session_id, **{"ai_type": "turn_completed", "extra_data.claim": claim})
	if not _update(engine, marker, status="completed" if completed else "aborted") and completed:
		emit(turn_marker(celery_id))  # the claim never reached the store


# --- loading ------------------------------------------------------------------------------------------------

def _query(session_id, **match):
	return {"_type": "ai", "_context.session_id": session_id, **match}


class StoreError(Exception):
	"""The store could not be read: what the run would start from is unknown."""


def _search(engine, query, tolerant=False, **kwargs):
	"""Docs of the store. A failed read is an error: it is never a session without docs, unless ``tolerant``."""
	try:
		return engine.search(query, **kwargs) or []
	except Exception as e:  # noqa: BLE001
		if not tolerant:
			raise StoreError(f'Failed to restore session from DB: {e}') from e
		console.print(Warning(message=f'Failed to restore session from DB: {e}'))
		return []


def _update(engine, query, **values):
	"""Set ``values`` on the docs of ``query``; how many it reached. A failed write leaves them as they are."""
	try:
		return engine.update(query, {"$set": values})
	except Exception as e:  # noqa: BLE001
		debug(f'store update failed: {e}', sub='runner.ai.session')
		return 0


def _expire_parked(engine, session_id, tolerant):
	"""Prompts an ended run left unanswered are superseded by the message that starts this one."""
	parked = _query(session_id, **{"status": "pending", "extra_data.run_ended": True})
	found = _search(engine, parked, tolerant)
	# One update per prompt: some drivers update a single matching doc per call.
	for prompt_uuid in sorted({(d.get("extra_data") or {}).get("prompt_uuid") for d in found} - {None}):
		_update(engine, {**parked, "extra_data.prompt_uuid": prompt_uuid}, status="timed_out")


def _order(doc):
	"""A steer takes its place in the conversation when the run reads it, not when it was written."""
	return (doc.get("extra_data") or {}).get("consumed_at") or doc.get("_timestamp") or 0


def _entries(docs, encryptor):
	"""``(doc, message)`` of the docs that are a message of the conversation, in the order the model got them."""
	entries, anchor = [], 0
	for doc in docs:
		if doc.get("ai_type") == "message_blocked":  # the messages the provider blocked are not sent again
			block([msg for _, msg in entries])
			continue
		message, stored = doc.get("message"), True
		if not (isinstance(message, dict) and message.get("role")):
			message, stored = compat.message(doc, encryptor), False
		if message is None:
			continue
		# A turn read from a doc without a message (a steer) reached the model after the results of the calls
		# that were running: those results go before it.
		at = anchor if message["role"] == "tool" else len(entries)
		entries.insert(at, (doc, compat.repaired(message)))
		anchor = anchor + 1 if message["role"] == "tool" else len(entries) if stored else anchor
	return entries


def _transcript(docs, encryptor):
	"""Messages of the stored docs: the first user turn, the last compaction summary, and what follows it."""
	entries = _entries(docs, encryptor)

	def turns(part):
		return [dict(msg) for doc, msg in part if doc.get("ai_type") != "chat_compacted"]

	at = _summarized(entries)
	if at is None:
		return turns(entries)
	cut, start = at
	first_user = [m for m in turns(entries[:start]) if m["role"] == "user"][:1]
	return first_user + [dict(entries[cut][1])] + turns(entries[start:cut]) + turns(entries[cut + 1:])


def _summarized(entries):
	"""``(cut, start)`` of the last compaction that made a summary: its entry, and the first entry it kept as it
	was. None when no compaction made one."""
	cut = next((i for i in range(len(entries) - 1, -1, -1) if entries[i][0].get("ai_type") == "chat_compacted"
	            and "kept_from" in (entries[i][0].get("extra_data") or {})), None)
	if cut is None:
		return None
	start, kept = cut, entries[cut][0]["extra_data"]["kept_from"]
	while kept > 0 and start > 0:  # `kept_from` counts the assistant and tool messages kept before the summary
		start -= 1
		kept -= entries[start][1]["role"] in ("assistant", "tool")
	return cut, start


def shown_history(messages, engine, session_id, encryptor=NullEncryptor()):
	"""``(messages, shift)`` to show for a resumed ``messages``: the stored turns its last summary stands for, then
	the summary and what follows it; ``shift`` is how far the messages kept moved. The model keeps the summary only:
	this is for display."""
	at = next((i for i in range(len(messages) - 1, -1, -1) if messages[i].get("role") == "user"
	           and classify_user_message(messages[i].get("content") or "")[0] == "summary"), None)
	if at is None or not session_id:
		return messages, 0
	try:
		docs = sorted(_search(engine, _query(session_id), include_internal=True), key=_order)
	except StoreError:  # the history is shown as it is
		return messages, 0
	docs = [d for d in docs if not (d.get("_context") or {}).get("subagent") and d.get("ai_type") != "turn_completed"]
	entries = _entries(docs, encryptor)
	cut = _summarized(entries)
	earlier = [dict(msg) for _, msg in entries[:cut[1]]] if cut else []
	if not earlier:
		return messages, 0
	return earlier + list(messages[at:]), len(earlier) - at


def _answered_tail(docs):
	"""Answer of the last end-of-turn prompt when no turn follows it: it was given after the run ended."""
	answered = [d for d in docs if d.get("ai_type") in compat.END_PROMPT_TYPES and d.get("status") == "answered"
	            and d.get("answer") and d["answer"] != DISMISS_ANSWER]
	if not answered:
		return ''
	# The results of a batch are recorded after the `stopped` doc of a `stop` in it: they are no turn.
	later = [d for d in docs if _order(d) > _order(answered[-1])]
	# A subagent handback is a tool result: a background one is stored whenever its job ends.
	turn = any((d.get("message") or {}).get("role") in ("user", "assistant")
	           or (not d.get("message") and d.get("ai_type") in ("prompt", "response", "steer")
	               and "subagent_session_id" not in (d.get("extra_data") or {})) for d in later)
	return '' if turn else answered[-1]["answer"]


def load(session_id, engine, encryptor=NullEncryptor(), celery_id='', saved=None, subagent=False):
	"""What a run starts from: the store docs of ``session_id``, or of a ``saved`` session, else its history file.
	A ``subagent`` reads its own docs, which carry its ``subagent`` mark."""
	session, tolerant = Session(), saved is not None  # a saved session also has its history file
	if celery_id and _search(engine, _query(session_id, **{
			"ai_type": "turn_completed", "status": "completed", "extra_data.turn_uuid": celery_id}), limit=1):
		session.completed = True
		return session
	if saved is not None:
		session_id = saved.get("session_id") or ''
	docs = []
	if session_id:
		_expire_parked(engine, session_id, tolerant)
		docs = sorted(_search(engine, _query(session_id), tolerant, include_internal=True), key=_order)
	# A subagent stores its own conversation under the same workspace: it is not this one. Nor is a turn marker.
	docs = [d for d in docs if (subagent or not (d.get("_context") or {}).get("subagent"))
	        and d.get("ai_type") != "turn_completed"]
	session.delivered = bool(celery_id) and any(
		d.get("ai_type") == "prompt" and (d.get("_context") or {}).get("celery_id") == celery_id for d in docs)
	maps = [d for d in docs if d.get("ai_type") == "pii_map"]
	docs = [d for d in docs if d.get("ai_type") != "pii_map"]
	session.found = bool(docs)
	session.history.messages = _transcript(docs, encryptor)
	# The run saves its history file at every step, but a store such as an end-of-run report can hold an older
	# state of the conversation: the newer of the two is resumed.
	newer = saved is not None and saved.get("mtime", 0) > max(map(_order, docs), default=0)
	messages = _read_json(saved["history_path"]) if saved is not None and (newer or not docs) else None
	if isinstance(messages, list):
		session.found, session.history.messages = True, messages
		maps = maps or compat.saved_maps(engine, saved.get("store_session_id"))
	for doc in maps:
		session.pii_map.update((doc.get("extra_data") or {}).get("pii_map") or {})
		session.hash_map.update((doc.get("extra_data") or {}).get("hash_map") or {})
	session.answer = _answered_tail(docs)
	if session.answer:
		session.history.add_user(encryptor.encrypt(session.answer))
	session.approvals = [
		((d.get("extra_data") or {}).get("permission_type"), (d.get("extra_data") or {}).get("value") or "", d["answer"])
		for d in docs if d.get("ai_type") == "permission" and d.get("status") == "answered"
		and d.get("answer") in ("allow", "allow_all")]
	session.lost_jobs = _lost_jobs(docs)
	pin = next((d["_context"]["ai_mode_is_auto"] for d in reversed(docs)
	            if "ai_mode_is_auto" in (d.get("_context") or {})), True)
	session.pinned = pin is False
	session.mode = _latest_mode(docs)
	return session


def _latest_mode(docs):
	"""The mode the last reply or mode change recorded (a change carries it as its content), '' when none did."""
	modes = (normalize_mode(_text(d.get("mode") if d.get("ai_type") == "response" else d.get("content")))
	         for d in reversed(docs) if d.get("ai_type") in ("response", "mode_changed"))
	return next((mode for mode in modes if mode in MODES), '')


def _lost_jobs(docs):
	"""The background jobs (by their call) with no record of their end: no run saw them end."""
	jobs = {}
	for doc in docs:
		if doc.get("ai_type") == "background_job":
			call_id = (doc.get("_context") or {}).get("tool_call_id")
			if call_id not in jobs or doc["extra_data"]["status"] != "running":  # an end wins, whatever its order
				jobs[call_id] = doc
	return [doc for doc in jobs.values() if doc["extra_data"]["status"] == "running"]


# --- local sessions -----------------------------------------------------------------------------------------

def _read_json(path):
	"""The JSON of a file; None when there is no path, no file, or no JSON in it."""
	if not path:
		return None
	try:
		with open(path, encoding='utf-8') as f:
			return json.load(f)
	except (ValueError, OSError, TypeError):
		return None


def read_events(folder):
	"""The notices saved with a session: ``{"at": <messages before it>, **item}``, oldest first."""
	events = _read_json(Path(folder) / EVENTS_FILE)
	return [e for e in events if isinstance(e, dict)] if isinstance(events, list) else []


def _as_dict(value):
	return value if isinstance(value, dict) else {}


def _text(value):
	return value if isinstance(value, str) else ''


def _decrypt_for_display(text, pii_map):
	"""A label with its placeholder tokens (``[HOST:xxxx]`` …) replaced by their real values, for display only.

	The picker never resumes from these fields, so showing the real targets is safe and far more readable than
	the stored placeholders. Longest placeholders first, so one that contains another is replaced whole.
	"""
	if not text or not pii_map:
		return text
	for placeholder, value in sorted(pii_map.items(), key=lambda kv: len(kv[0]), reverse=True):
		if placeholder in text:
			text = text.replace(placeholder, str(value))
	return text


def list_sessions(max_sessions=20, workspace=None):
	"""Resumable local sessions (one per saved history that holds a conversation), most recent first."""
	workspace_folder = glob.escape(get_workspace_folder_name(workspace)) if workspace else '*'
	candidates = []
	for path in glob.glob(str(Path(CONFIG.dirs.reports) / workspace_folder / 'tasks/*/history.json')):
		try:
			candidates.append((os.stat(path).st_mtime, Path(path)))
		except OSError:  # removed between the glob and the stat
			continue
	sessions = []
	for mtime, history_path in sorted(candidates, key=lambda c: c[0], reverse=True):
		if len(sessions) >= max_sessions:
			break
		try:
			session = _load_session(history_path, mtime)
		except Exception:  # noqa: BLE001 - one odd folder must not break the listing
			session = None
		if session is not None:
			sessions.append(session)
	return sessions


def _load_session(history_path, mtime):
	"""One session of the listing, or None when its history holds no conversation."""
	messages = _read_json(history_path)
	turns = [m for m in messages if isinstance(m, dict)] if isinstance(messages, list) else []
	if not any(m.get('role') in ('user', 'assistant') for m in turns):
		return None
	folder = history_path.parent
	report_path = compat.report_path(folder)
	data = _as_dict(_read_json(report_path))
	info = _as_dict(data.get('info'))
	context = _as_dict(info.get('context'))
	# A subagent's session is internal and cannot be resumed on its own, so it stays out of the picker.
	if context.get('parent_session_id') or context.get('subagent') or _as_dict(info.get('run_opts')).get('subagent'):
		return None
	ai_items = [i for i in _as_dict(data.get('results')).get('ai') or [] if isinstance(i, dict)] \
		if isinstance(_as_dict(data.get('results')).get('ai'), list) else []
	first = next((i for i in ai_items if i.get('ai_type') == 'prompt' and i.get('content')), {})
	first_context = _as_dict(first.get('_context'))
	session_id = next((sid for i in ai_items if (sid := _as_dict(i.get('_context')).get('session_id'))), '')
	prompt = first.get('content') or _as_dict(info.get('run_opts')).get('prompt') \
		or next((m.get('content') or '' for m in turns if m.get('role') == 'user'), '')
	targets = info.get('targets')
	# Decrypt the picker's display fields: the stored prompt and name carry placeholder tokens, not real values.
	pii_map = {}
	for item in ai_items:
		if item.get('ai_type') == 'pii_map':
			pii_map.update(_as_dict(item.get('extra_data')).get('pii_map') or {})

	def show(text):
		return _decrypt_for_display(text, pii_map)

	clean_targets = [show(t) for t in targets] if isinstance(targets, list) and all(
		isinstance(t, str) for t in targets) else []
	run_opts = _as_dict(info.get('run_opts'))
	# Model and mode as the session stands now: the latest turn that recorded them, else how it was launched.
	model = next((m for i in reversed(ai_items)
	              if (m := _text(i.get('model')) or _text(_as_dict(i.get('_context')).get('ai_model')))),
	             _text(run_opts.get('model')))
	mode_is_auto = next((bool(a) for i in reversed(ai_items)
	                     if (a := _as_dict(i.get('_context')).get('ai_mode_is_auto')) is not None), False)
	# The guardrails can be switched during the session: the last switch wins over the launch option.
	dangerous = next((d for i in reversed(ai_items)
	                  if (d := _as_dict(i.get('_context')).get('ai_dangerous')) is not None), run_opts.get('dangerous'))
	saved = _as_dict(_read_json(folder / SESSION_FILE))
	# The latest name the session was given: saved with its history, as it can be given after its last item.
	name = _text(saved.get('name')) or _text(first_context.get('session_name')) or _text(first_context.get('name'))
	return {
		'folder': str(folder),
		'history_path': str(history_path),
		'report_path': str(report_path) if report_path else '',
		'name': name,  # as stored: a resumed run saves it again
		'display_name': show(name),
		'prompt': show(prompt) if isinstance(prompt, str) else '',
		'session_id': session_id,
		# The id its store docs carry: from the report, else from the file saved next to the history.
		'store_session_id': (session_id or context.get('session_id')
		                     or saved.get('session_id') or ''),
		'targets': clean_targets,
		'message_count': sum(1 for m in turns if m.get('role') in ('user', 'assistant')),
		'model': model,
		'mode': _latest_mode(ai_items) or normalize_mode(_text(run_opts.get('mode'))),
		'mode_is_auto': mode_is_auto,
		'dangerous': bool(dangerous),
		'timestamp': info.get('end_time') or info.get('start_time') or 0,
		'mtime': mtime,
	}


def _relative_time(ts):
	"""A short, human 'time since' for a session timestamp (``3m``, ``5h``, ``2d`` ago, then the date)."""
	try:
		delta = max(0, int(datetime.now().timestamp() - ts))
	except (TypeError, ValueError, OverflowError):
		return ''
	if delta < 60:
		return 'just now'
	if delta < 3600:
		return f'{delta // 60}m ago'
	if delta < 86400:
		return f'{delta // 3600}h ago'
	days = delta // 86400
	return f'{days}d ago' if days < 7 else ''  # older than a week: the caller shows the date instead


def _session_title(session):
	"""The one-line heading of a session: its user-given name, else the first prompt (never both)."""
	name, prompt = session.get('display_name') or session.get('name', ''), session.get('prompt', '')
	# An automatic name is just the start of the prompt; a real name replaces the prompt rather than prefixing it.
	custom = bool(name) and (not prompt or not prompt.startswith(name.rstrip('.')))
	return ' '.join((name if custom else (prompt or name)).split())


def _session_meta(session):
	"""Ordered ``(text, style)`` detail chips for a session: how recent, how long, model, mode, risk, targets."""
	chips = []
	n = session.get('message_count') or 0
	if n:
		chips.append((f"{n} msg" + ("s" if n != 1 else ""), 'dim'))
	rel = _relative_time(session.get('mtime') or 0) or datetime.fromtimestamp(
		session.get('mtime') or 0).strftime('%Y-%m-%d')
	chips.append((rel, 'dim'))
	mode = session.get('mode') or ''
	if session.get('mode_is_auto'):
		mode = f"auto·{mode}" if mode and mode != 'auto' else 'auto'
	if mode:
		chips.append((mode, 'mode'))
	model = session.get('model') or ''
	if model:
		chips.append((model.split('/')[-1], 'model'))
	if session.get('dangerous'):
		chips.append(("⚠ dangerous", 'danger'))
	targets = session.get('targets') or []
	if targets:
		shown = ', '.join(targets[:2]) + (f" +{len(targets) - 2}" if len(targets) > 2 else '')
		chips.append((shown, 'target'))
	return chips


def _session_label(session, max_label=None):
	"""``(title, detail)`` of a session in a picker: its heading, then a plain ``·``-joined detail line."""
	title = _session_title(session)
	if max_label is not None and len(title) > max_label:
		title = title[:max_label - 1] + '…'
	return title, ' · '.join(text for text, _ in _session_meta(session))


# Rich style per detail-chip kind, for the front ends that colour the detail line.
_CHIP_STYLES = {'danger': 'bold red', 'mode': 'cyan', 'model': 'dim', 'target': 'green', 'dim': 'dim'}


def _session_detail_markup(session):
	"""The detail line as Rich markup: the same chips as :func:`_session_meta`, each in its style."""
	from rich.markup import escape
	return ' [dim]·[/] '.join(
		f"[{_CHIP_STYLES.get(style, 'dim')}]{escape(text)}[/]" for text, style in _session_meta(session))


def session_choices(sessions, width):
	"""One distinct single-line choice per session, for a front end that draws its own list."""
	by_choice = {}
	for session in sessions:
		choice = "> " + "  —  ".join(_session_label(session))
		choice = choice if len(choice) <= width else choice[:width - 1] + '…'
		by_choice[f"{choice} #{len(by_choice) + 1}" if choice in by_choice else choice] = session
	return by_choice


def show_session_picker(sessions=None):
	"""Terminal menu of the sessions to resume; the picked one, or None."""
	from secator.rich import InteractiveMenu
	sessions = list_sessions() if sessions is None else sessions
	if not sessions:
		console.print(Warning(message='No previous AI sessions found.'))
		return None
	max_label = shutil.get_terminal_size().columns - 10  # room for the menu prefix
	options = [{"label": _session_title(s)[:max_label] or '(unnamed session)',
	            "description": _session_detail_markup(s)} for s in sessions]
	picked = InteractiveMenu("Resume a session", options + [{"label": "Cancel"}]).show()
	return sessions[picked[0]] if picked is not None and picked[0] < len(sessions) else None


def print_session_results(session):
	"""Print what a saved session stored (findings and conversation), oldest first."""
	from secator.output_types import OUTPUT_TYPES
	from secator.query._base import is_internal_doc
	type_map = {cls.__name__.lower(): cls for cls in OUTPUT_TYPES}
	results = _as_dict(_as_dict(_read_json(session.get('report_path'))).get('results'))
	items = [(item, type_map[name]) for name, group in results.items() if name in type_map and isinstance(group, list)
	         for item in group if isinstance(item, dict) and not is_internal_doc(item)]
	for item, cls in sorted(items, key=lambda pair: pair[0].get('_timestamp') or 0):
		try:
			console.print(cls.load(item), highlight=False)
		except Exception:  # noqa: BLE001 - one unreadable item does not stop the replay
			continue
