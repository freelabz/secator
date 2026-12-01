"""The session of an ai run: what `load()` rebuilds from a store or a saved history, and how the task resumes."""
import contextlib
import copy
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from secator.ai.encryption import NullEncryptor
from secator.definitions import ADDONS_ENABLED
from secator.query._base import is_internal_doc

# Imported with the test module, never from inside a test: these helpers hold the runner class, which
# must be the one every other module of the session uses.
if ADDONS_ENABLED.get('ai', False):
	from tests.unit.test_ai_loop import _drain, _runner_ctx, _tool_run
	from tests.unit.test_ai_resilience import _make_loop_task, _tc


def _field(doc, path):
	for key in path.split("."):
		doc = doc.get(key) if isinstance(doc, dict) else None
	return doc


class FakeStore:
	"""A query engine over a list of docs: dotted-path equality, ``$set`` updates, internal docs hidden by default."""

	def __init__(self, docs=(), name="mongodb"):
		self.docs = [copy.deepcopy(d) for d in docs]
		self.backend = SimpleNamespace(name=name)
		self.ops = []  # ("search" | "update", query), in call order

	def _matching(self, query):
		return [d for d in self.docs if all(_field(d, path) == value for path, value in query.items())]

	def search(self, query, limit=None, include_internal=False):
		self.ops.append(("search", dict(query)))
		found = [copy.deepcopy(d) for d in self._matching(query) if include_internal or not is_internal_doc(d)]
		return found[:limit] if limit else found

	def update(self, query, update):
		self.ops.append(("update", dict(query)))
		matched = self._matching(query)
		for doc in matched:
			for path, value in update["$set"].items():
				*parents, leaf = path.split(".")
				for key in parents:
					doc = doc.setdefault(key, {})
				doc[leaf] = value
		return len(matched)


class _DownStore:
	"""A store that cannot be reached."""

	def search(self, query, limit=None, include_internal=False):
		raise RuntimeError("store down")

	def update(self, query, update):
		raise RuntimeError("store down")


class _TaggingEncryptor(NullEncryptor):
	"""Marks what it encrypts, so a test tells an encrypted text from one passed through."""

	def encrypt(self, text):
		return f"ENC({text})"


def _doc(ai_type, timestamp, session="s", **fields):
	"""One stored ai doc of a session."""
	context = {"session_id": session, **fields.pop("_context", {})}
	return {"_type": "ai", "ai_type": ai_type, "_timestamp": timestamp, "_context": context, **fields}


def _user(timestamp, content, session="s", **fields):
	return _doc("prompt", timestamp, session, message={"role": "user", "content": content}, **fields)


def _assistant(timestamp, content=None, calls=(), session="s", **fields):
	message = {"role": "assistant", "content": content}
	if calls:
		message["tool_calls"] = [_call(call_id, name) for call_id, name in calls]
	return _doc("response", timestamp, session, message=message, **fields)


def _tool(timestamp, call_id, content="{}", name="run_shell", session="s"):
	message = {"role": "tool", "tool_call_id": call_id, "name": name, "content": content}
	return _doc("tool_result", timestamp, session, message=message)


def _call(call_id, name="run_shell"):
	return {"id": call_id, "type": "function", "function": {"name": name, "arguments": "{}"}}


def _load(docs, session_id="s", **kwargs):
	from secator.ai.session import load
	return load(session_id, FakeStore(docs), **kwargs)


def _contents(session):
	return [m.get("content") for m in session.history.messages]


class TestLoadTranscript(unittest.TestCase):
	"""`load()` rebuilds the conversation from the `message` each stored doc carries."""

	def test_messages_restored_verbatim_in_timestamp_order(self):
		docs = [
			_assistant(4, "port 80 is open"),
			_tool(3, "c1", "80/open", name="run_task"),
			_user(1, "scan example.com"),
			_assistant(2, calls=[("c1", "run_task")]),
			_doc("shell", 2.5, content="nmap example.com"),  # no message: not a turn
		]
		store = FakeStore(docs)
		from secator.ai.session import load
		session = load("s", store)
		self.assertTrue(session.found)
		self.assertEqual(session.history.messages, [
			{"role": "user", "content": "scan example.com"},
			{"role": "assistant", "content": None, "tool_calls": [_call("c1", "run_task")]},
			{"role": "tool", "tool_call_id": "c1", "name": "run_task", "content": "80/open"},
			{"role": "assistant", "content": "port 80 is open"},
		])
		# One read of the session's docs, internal docs included (the placeholder map is one).
		self.assertEqual([q for op, q in store.ops if op == "search"][-1], {"_type": "ai", "_context.session_id": "s"})

	def test_loaded_history_has_no_system_message(self):
		"""The caller sets the system message: it depends on the mode the run ends up in."""
		session = _load([_user(1, "hello"), _assistant(2, "hi")])
		self.assertEqual([m["role"] for m in session.history.messages], ["user", "assistant"])
		session.history.set_system("SYSTEM PROMPT")
		self.assertEqual(session.history.messages[0], {"role": "system", "content": "SYSTEM PROMPT"})
		self.assertEqual(len(session.history.messages), 3)

	def test_no_docs_is_not_found(self):
		session = _load([])
		self.assertFalse(session.found)
		self.assertFalse(session.completed)
		self.assertEqual(session.history.messages, [])
		self.assertEqual((session.mode, session.pinned, session.answer, session.approvals), ('', False, '', []))

	def test_unreachable_store_is_a_store_without_the_session(self):
		from secator.ai.session import load
		session = load("s", _DownStore())
		self.assertFalse(session.found)
		self.assertEqual(session.history.messages, [])

	def test_subagent_docs_are_not_this_conversation(self):
		"""A subagent stores its own conversation under the session id of its parent."""
		session = _load([
			_user(1, "parent question"),
			_user(2, "## Objective sub", _context={"subagent": "Exploit X"}),
			_assistant(3, "sub working", _context={"subagent": "Exploit X"}, mode="exploit"),
			_assistant(4, "parent answer"),
		])
		self.assertEqual(_contents(session), ["parent question", "parent answer"])
		self.assertEqual(session.mode, '')

	def test_only_subagent_docs_is_not_found(self):
		self.assertFalse(_load([_user(1, "sub", _context={"subagent": "X"})]).found)

	def test_messages_are_copies_of_the_stored_ones(self):
		store = FakeStore([_user(1, "scan example.com")])
		from secator.ai.session import load
		session = load("s", store)
		session.history.messages[0]["content"] = "mutated"
		self.assertEqual(store.docs[0]["message"]["content"], "scan example.com")

	def test_messages_are_not_encrypted_again(self):
		"""A stored message was encrypted when it was stored."""
		from secator.ai.encryption import SensitiveDataEncryptor
		encryptor = SensitiveDataEncryptor()
		plaintext = "scan admin@example.com now"
		stored = encryptor.encrypt(plaintext)
		self.assertNotEqual(stored, plaintext)
		session = _load([_user(1, stored)], encryptor=_TaggingEncryptor())
		self.assertEqual(_contents(session), [stored])
		self.assertEqual(encryptor.decrypt(session.history.messages[0]["content"]), plaintext)

	def test_only_the_asked_session_is_read(self):
		docs = [
			_user(1, "A: scan host1", session="A"), _user(1, "B: scan host2", session="B"),
			_assistant(2, "A: host1 has port 80 open", session="A", mode="scan"),
			_assistant(2, "B: host2 has port 443 open", session="B", mode="exploit"),
			_user(3, "A: anything else?", session="A"),
		]
		a, b = _load(docs, "A"), _load(docs, "B")
		self.assertEqual(_contents(a), ["A: scan host1", "A: host1 has port 80 open", "A: anything else?"])
		self.assertEqual(_contents(b), ["B: scan host2", "B: host2 has port 443 open"])
		self.assertEqual((a.mode, b.mode), ("scan", "exploit"))

	def test_capped_message_restores_as_stored(self):
		from secator.ai.history import cap_message, MAX_PERSISTED_MESSAGE_CHARS
		oversized = "y" * (MAX_PERSISTED_MESSAGE_CHARS * 3)
		capped = cap_message({"role": "assistant", "content": oversized})
		self.assertLessEqual(len(capped["content"]), MAX_PERSISTED_MESSAGE_CHARS + 20)  # room for the marker
		self.assertIn("[capped]", capped["content"])
		session = _load([_user(1, "summarize everything"), _doc("response", 2, message=capped)])
		self.assertEqual(session.history.messages[-1], capped)

	def test_steer_takes_its_place_when_it_was_read(self):
		"""A steer written during a long call is a turn of the conversation where the run consumed it."""
		session = _load([
			_user(1, "scan it"),
			_doc("steer", 2, message={"role": "user", "content": "[User interjected]: only port 80"},
			     extra_data={"consumed_at": 4.5}),
			_assistant(3, calls=[("c1", "run_task")]),
			_tool(4, "c1", "80/open", name="run_task"),
			_assistant(5, "port 80 only"),
			_doc("steer", 6, message={"role": "user", "content": "[User interjected]: thanks"}),  # no `consumed_at`
		])
		self.assertEqual([m["role"] for m in session.history.messages],
		                 ["user", "assistant", "tool", "user", "assistant", "user"])
		self.assertEqual(session.history.messages[3]["content"], "[User interjected]: only port 80")
		self.assertEqual(session.history.messages[5]["content"], "[User interjected]: thanks")

	def test_real_json_store_restores_like_the_fake_one(self):
		from secator.ai.session import load
		from secator.query import QueryEngine
		from secator.query.json import JsonBackend
		tmp = tempfile.mkdtemp(prefix="secator-test-reports-")
		self.addCleanup(shutil.rmtree, tmp, True)
		workspace = "wscrossbackend"
		task_dir = Path(tmp) / workspace / "tasks" / "task1"
		task_dir.mkdir(parents=True)
		docs = [_user(1, "scan example.com", session="CROSS"), _assistant(2, "port 80 is open", session="CROSS")]
		(task_dir / "report.json").write_text(json.dumps({"results": {"ai": docs}}))
		engine = QueryEngine(workspace_id=workspace, context={"drivers": ["local"], "workspace_name": workspace})
		self.assertIsInstance(engine.backend, JsonBackend)
		engine.backend.reports_dir = Path(tmp)
		session = load("CROSS", engine)
		self.assertTrue(session.found)
		self.assertEqual(_contents(session), ["scan example.com", "port 80 is open"])
		self.assertEqual(session.history.messages, _load(docs, "CROSS").history.messages)


class TestLoadInterruptedCalls(unittest.TestCase):
	"""A tool call without a result gets one in the copy sent to the model only, never in the history."""

	def _interrupted(self):
		return _load([
			_user(1, "run three echos"),
			_assistant(2, calls=[("tc_a", "run_shell"), ("tc_b", "run_shell"), ("tc_c", "run_shell")]),
			_doc("permission", 3, status="pending", content="Allow echo?"),
		])

	def test_loaded_history_is_not_repaired(self):
		session = self._interrupted()
		self.assertEqual([m["role"] for m in session.history.messages], ["user", "assistant"])

	def test_model_copy_reads_the_calls_as_not_run(self):
		from secator.ai.history import TOOL_NOT_RUN_RESULT
		session = self._interrupted()
		tools = [m for m in session.history.to_messages() if m["role"] == "tool"]
		self.assertEqual([m["tool_call_id"] for m in tools], ["tc_a", "tc_b", "tc_c"])
		self.assertTrue(all(m["content"] == TOOL_NOT_RUN_RESULT for m in tools))
		# Asking for the model's copy, however often, leaves the history as it was stored.
		session.history.to_messages()
		self.assertEqual([m["role"] for m in session.history.messages], ["user", "assistant"])

	def test_two_calls_with_one_id_get_one_result(self):
		from secator.ai.history import ChatHistory, TOOL_NOT_RUN_RESULT
		history = ChatHistory()
		history.messages = [
			{"role": "user", "content": "go"},
			{"role": "assistant", "content": None, "tool_calls": [_call("dup"), _call("dup"), _call("other")]},
		]
		tools = [m for m in history.to_messages() if m["role"] == "tool"]
		self.assertEqual([m["tool_call_id"] for m in tools], ["dup", "other"])
		self.assertTrue(all(m["content"] == TOOL_NOT_RUN_RESULT for m in tools))

	def test_result_that_arrived_is_kept_and_only_the_missing_one_is_made_up(self):
		from secator.ai.history import TOOL_NOT_RUN_RESULT
		session = _load([
			_user(1, "go"),
			_assistant(2, calls=[("c1", "run_shell"), ("c2", "run_shell")]),
			_tool(3, "c1", "done"),
		])
		tools = [m for m in session.history.to_messages() if m["role"] == "tool"]
		self.assertEqual([(m["tool_call_id"], m["content"]) for m in tools], [("c1", "done"), ("c2", TOOL_NOT_RUN_RESULT)])
		self.assertEqual(len(session.history.messages), 3)


class TestLoadCompaction(unittest.TestCase):
	"""The newest compaction doc that carries its summary cuts the transcript."""

	SUMMARY = {"role": "user", "content": "Summary of previous iterations:\n\nscanned, found port 80"}

	def _docs(self, kept_from, **compacted):
		compacted = compacted or {"message": dict(self.SUMMARY), "extra_data": {"kept_from": kept_from}}
		return [
			_user(1, "u1"),
			_assistant(2, "a1", calls=[("c1", "run_shell")]),
			_tool(3, "c1", "t1"),
			_user(4, "u2"),
			_assistant(5, "a2", calls=[("c2", "run_shell")]),
			_tool(6, "c2", "t2"),
			_assistant(7, "a3"),
			_doc("chat_compacted", 8, content="Chat history compacted", **compacted),
			_user(9, "u3"),
			_assistant(10, "a4"),
		]

	def _texts(self, docs):
		summary = self.SUMMARY["content"]
		return ["SUMMARY" if text == summary else text for text in _contents(_load(docs))]

	def test_keeps_first_user_turn_summary_and_what_follows(self):
		self.assertEqual(self._texts(self._docs(0)), ["u1", "SUMMARY", "u3", "a4"])

	def test_kept_from_counts_assistant_and_tool_messages(self):
		self.assertEqual(self._texts(self._docs(3)), ["u1", "SUMMARY", "a2", "t2", "a3", "u3", "a4"])

	def test_user_turn_among_the_kept_messages_is_not_counted(self):
		self.assertEqual(self._texts(self._docs(4)), ["u1", "SUMMARY", "t1", "u2", "a2", "t2", "a3", "u3", "a4"])

	def test_kept_from_beyond_the_transcript_keeps_it_all_once(self):
		self.assertEqual(
			self._texts(self._docs(50)), ["SUMMARY", "u1", "a1", "t1", "u2", "a2", "t2", "a3", "u3", "a4"])

	def test_summary_message_is_restored_as_stored(self):
		session = _load(self._docs(0))
		self.assertEqual(session.history.messages[1], self.SUMMARY)

	def test_compaction_doc_without_message_is_ignored(self):
		docs = self._docs(0, extra_data={"kept_from": 0})
		self.assertEqual(self._texts(docs), ["u1", "a1", "t1", "u2", "a2", "t2", "a3", "u3", "a4"])

	def test_compaction_doc_without_kept_from_is_no_cut(self):
		docs = self._docs(0, message=dict(self.SUMMARY))
		self.assertEqual(self._texts(docs), ["u1", "a1", "t1", "u2", "a2", "t2", "a3", "u3", "a4"])

	def test_older_compaction_doc_is_ignored(self):
		older = _doc("chat_compacted", 3.5, message={"role": "user", "content": "older summary"},
		             extra_data={"kept_from": 0})
		docs = self._docs(3) + [older]
		self.assertEqual(self._texts(docs), ["u1", "SUMMARY", "a2", "t2", "a3", "u3", "a4"])

	def test_newest_of_two_compactions_cuts(self):
		newer = _doc("chat_compacted", 11, message={"role": "user", "content": "newer summary"},
		             extra_data={"kept_from": 1})
		docs = self._docs(3) + [newer, _assistant(12, "a5")]
		self.assertEqual(self._texts(docs), ["u1", "newer summary", "a4", "a5"])


class TestLoadEarlierVersions(unittest.TestCase):
	"""A session whose docs carry no `message` is read as text: its prompts, replies and steers."""

	def test_text_turns_in_timestamp_order(self):
		session = _load([
			_doc("response", 2, content="Hi, how can I help?"),
			_doc("prompt", 1, content="Hello"),
			_doc("shell", 3, content="nmap -p- host"),
			_doc("prompt", 4, content="Scan the target"),
			_doc("steer", 4.5, content="only port 80"),
			_doc("stopped", 5, content="What next?"),
			_doc("response", 6, content="Found 2 open ports."),
		])
		self.assertEqual(session.history.messages, [
			{"role": "user", "content": "Hello"},
			{"role": "assistant", "content": "Hi, how can I help?"},
			{"role": "user", "content": "Scan the target"},
			{"role": "user", "content": "[User interjected]: only port 80"},
			{"role": "assistant", "content": "Found 2 open ports."},
		])

	def test_empty_text_is_skipped(self):
		session = _load([_doc("prompt", 1, content=""), _doc("response", 2, content="Real answer")])
		self.assertEqual(session.history.messages, [{"role": "assistant", "content": "Real answer"}])

	def test_text_is_encrypted(self):
		"""Text docs hold what the user saw: clear text."""
		session = _load([_doc("prompt", 1, content="scan 10.0.0.1")], encryptor=_TaggingEncryptor())
		self.assertEqual(session.history.messages, [{"role": "user", "content": "ENC(scan 10.0.0.1)"}])

	def test_subagent_handback_is_not_a_turn(self):
		session = _load([
			_doc("prompt", 1, content="exploit it"),
			_doc("response", 2, content="handback", extra_data={"subagent_session_id": "sub-1"}),
			_doc("response", 3, content="done"),
		])
		self.assertEqual(_contents(session), ["exploit it", "done"])

	def test_text_of_a_doc_is_not_read_once_any_doc_carries_a_message(self):
		session = _load([
			_doc("prompt", 1, content="shown text"),
			_user(2, "stored message"),
			_doc("response", 3, content="shown reply"),
		])
		self.assertEqual(_contents(session), ["stored message"])

	def test_follow_up_is_the_earlier_name_of_stopped(self):
		session = _load([
			_doc("prompt", 1, content="Scan the target"),
			_doc("response", 2, content="Which host?"),
			_doc("follow_up", 3, content="Which host?", status="answered", answer="scanme.nmap.org"),
		])
		self.assertEqual(session.answer, "scanme.nmap.org")
		self.assertEqual(_contents(session), ["Scan the target", "Which host?", "scanme.nmap.org"])

	def test_report_path_prefers_report_json(self):
		from secator.ai import compat
		folder = Path(tempfile.mkdtemp(prefix="secator-test-"))
		self.addCleanup(shutil.rmtree, folder, True)
		self.assertIsNone(compat.report_path(folder))
		(folder / "report_ai.json").write_text("{}")
		self.assertEqual(compat.report_path(folder), folder / "report_ai.json")
		(folder / "report.json").write_text("{}")
		self.assertEqual(compat.report_path(folder), folder / "report.json")


class TestLoadAnswer(unittest.TestCase):
	"""An end-of-turn prompt answered after its run ended is the next user turn."""

	def test_trailing_answer_is_the_next_user_turn(self):
		session = _load([
			_user(1, "Scan the target"),
			_assistant(2, "Which host should I scan?"),
			_doc("stopped", 3, content="Which host?", status="answered", answer="scanme.nmap.org"),
		])
		self.assertEqual(session.answer, "scanme.nmap.org")
		self.assertEqual(_contents(session), ["Scan the target", "Which host should I scan?", "scanme.nmap.org"])
		self.assertEqual(session.history.messages[-1]["role"], "user")

	def test_trailing_answer_of_a_text_only_session(self):
		session = _load([
			_doc("prompt", 1, content="Scan the target"),
			_doc("response", 2, content="Which host should I scan?"),
			_doc("stopped", 3, content="Which host?", status="answered", answer="scanme.nmap.org"),
		])
		self.assertEqual(_contents(session), ["Scan the target", "Which host should I scan?", "scanme.nmap.org"])

	def test_answer_is_encrypted_in_the_history_only(self):
		session = _load([
			_user(1, "Scan the target"),
			_doc("stopped", 2, content="Which host?", status="answered", answer="10.0.0.1"),
		], encryptor=_TaggingEncryptor())
		self.assertEqual(session.answer, "10.0.0.1")
		self.assertEqual(session.history.messages[-1], {"role": "user", "content": "ENC(10.0.0.1)"})

	def test_answer_given_during_the_run_is_not_added_twice(self):
		"""The run that got the answer stored it as its own turn."""
		for docs in (
			[_user(1, "Scan the target"), _assistant(2, "Which host?"),
			 _doc("stopped", 3, content="Which host?", status="answered", answer="scanme.nmap.org"),
			 _user(4, "scanme.nmap.org"), _assistant(5, "Scanning...")],
			[_doc("prompt", 1, content="Scan the target"), _doc("response", 2, content="Which host?"),
			 _doc("stopped", 3, content="Which host?", status="answered", answer="scanme.nmap.org"),
			 _doc("prompt", 4, content="scanme.nmap.org"), _doc("response", 5, content="Scanning...")],
		):
			session = _load(docs)
			self.assertEqual(session.answer, '')
			self.assertEqual(_contents(session), ["Scan the target", "Which host?", "scanme.nmap.org", "Scanning..."])

	def test_results_of_the_batch_recorded_after_the_stop_are_no_turn(self):
		session = _load([
			_user(1, "plan it"),
			_assistant(2, calls=[("tc_plan", "update_plan"), ("tc_stop", "stop")]),
			_doc("stopped", 3, content="Go?", status="answered", answer="yes"),
			_tool(4, "tc_plan", '{"status":"acknowledged"}', name="update_plan"),
		])
		self.assertEqual(session.answer, "yes")
		self.assertEqual(session.history.messages[-1], {"role": "user", "content": "yes"})

	def test_later_turn_means_the_answer_is_already_in_the_transcript(self):
		session = _load([
			_user(1, "plan it"),
			_assistant(2, calls=[("tc_stop", "stop")]),
			_doc("stopped", 3, content="Go?", status="answered", answer="yes"),
			_tool(4, "tc_x", "{}", name="x"),
			_user(5, "yes"),
			_assistant(6, "On it."),
		])
		self.assertEqual(session.answer, '')
		self.assertEqual(_contents(session).count("yes"), 1)
		self.assertEqual(session.history.messages[-1], {"role": "assistant", "content": "On it."})

	def test_dismissed_prompt_is_never_a_message(self):
		from secator.ai.interactivity import DISMISS_ANSWER
		from secator.ai import session as session_module
		self.assertIs(DISMISS_ANSWER, session_module.DISMISS_ANSWER)
		session = _load([
			_user(1, "Scan the target"),
			_assistant(2, "Done. What next?"),
			_doc("stopped", 3, content="What next?", status="answered", answer=DISMISS_ANSWER),
		])
		self.assertEqual(session.answer, '')
		self.assertEqual(_contents(session), ["Scan the target", "Done. What next?"])

	def test_unanswered_prompt_adds_nothing(self):
		session = _load([_user(1, "Scan"), _doc("stopped", 2, content="What next?", status="pending")])
		self.assertEqual(session.answer, '')
		self.assertEqual(_contents(session), ["Scan"])


class TestLoadState(unittest.TestCase):
	"""Mode, pin, approvals and placeholder maps of the stored session."""

	def test_mode_is_the_one_of_the_newest_reply(self):
		session = _load([
			_user(1, "hi"), _assistant(2, "hello", mode="chat"),
			_user(3, "scan it"), _assistant(4, "scanning", mode="scan"),
			_user(5, "and now?"),
		])
		self.assertEqual(session.mode, "scan")
		self.assertFalse(session.pinned)

	def test_mode_change_after_the_last_reply_wins(self):
		session = _load([_assistant(1, "scanning", mode="scan"), _doc("mode_changed", 2, content="exploit")])
		self.assertEqual(session.mode, "exploit")

	def test_earlier_mode_name_is_normalised(self):
		self.assertEqual(_load([_assistant(1, "x", mode="attack")]).mode, "scan")
		self.assertEqual(_load([_doc("mode_changed", 1, content="attack")]).mode, "scan")

	def test_doc_without_a_known_mode_is_passed_over(self):
		session = _load([
			_assistant(1, "x", mode="exploit"), _doc("mode_changed", 2, content="auto"), _assistant(3, "no mode")])
		self.assertEqual(session.mode, "exploit")

	def test_no_mode_stored(self):
		self.assertEqual(_load([_user(1, "hi")]).mode, '')

	def test_pin_is_read_from_the_newest_doc(self):
		pinned = _load([
			_assistant(1, "x", mode="scan", _context={"ai_mode_is_auto": True}),
			_assistant(2, "y", mode="chat", _context={"ai_mode_is_auto": False}),
		])
		self.assertEqual((pinned.mode, pinned.pinned), ("chat", True))
		released = _load([
			_assistant(1, "x", mode="chat", _context={"ai_mode_is_auto": False}),
			_assistant(2, "y", mode="scan", _context={"ai_mode_is_auto": True}),
		])
		self.assertEqual((released.mode, released.pinned), ("scan", False))

	def test_doc_without_the_pin_key_is_passed_over(self):
		session = _load([_assistant(1, "x", mode="chat", _context={"ai_mode_is_auto": False}), _user(2, "more")])
		self.assertTrue(session.pinned)

	def test_approvals_are_the_allowed_permission_prompts(self):
		def permission(timestamp, value, status="answered", answer=None, permission_type="shell"):
			return _doc("permission", timestamp, content=f"Allow {value}?", status=status, answer=answer,
			            extra_data={"permission_type": permission_type, "value": value})
		session = _load([
			_user(1, "go"),
			permission(2, "nmap", answer="allow"),
			permission(3, "rm", answer="deny"),
			permission(4, "example.com", answer="allow_all", permission_type="target"),
			permission(5, "curl", status="pending"),
			permission(6, "wget", status="timed_out", answer="allow"),
			_doc("permission", 7, content="Allow?", status="answered", answer="allow", extra_data={}),
			_doc("stopped", 8, content="Go?", status="answered", answer="allow"),
			_user(9, "next"),
		])
		self.assertEqual(session.approvals, [
			("shell", "nmap", "allow"), ("target", "example.com", "allow_all"), (None, "", "allow")])

	def test_placeholder_maps_are_merged_and_never_a_message(self):
		session = _load([
			_user(1, "look at [HOST:aaaaaaaaaaaa]"),
			_doc("pii_map", 2, content="", extra_data={
				"pii_map": {"[HOST:aaaaaaaaaaaa]": "a.example.com"}, "hash_map": {"aaaaaaaaaaaa": "a.example.com"}}),
			_doc("pii_map", 3, content="", extra_data={
				"pii_map": {"[HOST:bbbbbbbbbbbb]": "b.example.com"}, "hash_map": {"bbbbbbbbbbbb": "b.example.com"}}),
			_doc("pii_map", 1, session="other", content="", extra_data={"pii_map": {"[HOST:cccccccccccc]": "c"}}),
		])
		self.assertEqual(session.pii_map, {"[HOST:aaaaaaaaaaaa]": "a.example.com", "[HOST:bbbbbbbbbbbb]": "b.example.com"})
		self.assertEqual(session.hash_map, {"aaaaaaaaaaaa": "a.example.com", "bbbbbbbbbbbb": "b.example.com"})
		self.assertNotIn("a.example.com", json.dumps(session.history.messages))

	def test_map_alone_is_not_a_conversation(self):
		session = _load([_doc("pii_map", 1, content="", extra_data={"pii_map": {"[HOST:aaaaaaaaaaaa]": "a"}})])
		self.assertFalse(session.found)
		self.assertEqual(session.pii_map, {"[HOST:aaaaaaaaaaaa]": "a"})

	def test_map_update_then_load_round_trip(self):
		"""The map is one doc per session: added once, then updated in place."""
		from secator.ai.encryption import SensitiveDataEncryptor
		from secator.ai.session import load, pii_map_update
		encryptor = SensitiveDataEncryptor()
		placeholder = encryptor.encrypt("host.example.com")
		store = FakeStore([_user(1, placeholder)])
		item = pii_map_update(store, "s", encryptor)
		self.assertEqual((item.ai_type, item.extra_data["pii_map"]), ("pii_map", encryptor.pii_map))
		store.docs.append({**item.toDict(), "_context": {"session_id": "s"}})
		encryptor.encrypt("other.example.com")
		self.assertIsNone(pii_map_update(store, "s", encryptor))
		self.assertEqual(len([d for d in store.docs if d["ai_type"] == "pii_map"]), 1)
		session = load("s", store)
		self.assertEqual(session.pii_map, encryptor.pii_map)
		self.assertEqual(session.hash_map, encryptor.hash_map)
		resumed = SensitiveDataEncryptor()
		resumed.pii_map.update(session.pii_map)
		resumed.hash_map.update(session.hash_map)
		self.assertEqual(resumed.decrypt(session.history.messages[0]["content"]), "host.example.com")


class TestLoadDelivery(unittest.TestCase):
	"""A delivery that already ran to its end is not run again; prompts an ended run left open expire."""

	def _parked(self, timestamp, prompt_uuid, status="pending", run_ended=True, ai_type="stopped", **fields):
		extra = {"prompt_uuid": prompt_uuid, **({"run_ended": True} if run_ended else {})}
		return _doc(ai_type, timestamp, content="?", status=status, extra_data=extra, **fields)

	def test_marker_of_this_delivery_means_completed_and_nothing_else_is_read(self):
		from secator.ai.session import load, turn_marker
		marker = turn_marker("delivery-1")
		self.assertEqual((marker.ai_type, marker.extra_data), ("turn_completed", {"turn_uuid": "delivery-1"}))
		store = FakeStore([
			_user(1, "hi"), self._parked(2, "p1"),
			{**marker.toDict(), "_context": {"session_id": "s"}},
		])
		session = load("s", store, celery_id="delivery-1")
		self.assertTrue(session.completed)
		self.assertFalse(session.found)
		self.assertEqual(session.history.messages, [])
		self.assertEqual(store.ops, [("search", {
			"_type": "ai", "_context.session_id": "s", "ai_type": "turn_completed",
			"extra_data.turn_uuid": "delivery-1"})])
		self.assertEqual(store.docs[1]["status"], "pending")

	def test_marker_of_another_delivery_or_session_does_not_count(self):
		from secator.ai.session import load, turn_marker
		docs = [
			_user(1, "hi"),
			{**turn_marker("delivery-0").toDict(), "_context": {"session_id": "s"}},
			{**turn_marker("delivery-1").toDict(), "_context": {"session_id": "other"}},
		]
		session = load("s", FakeStore(docs), celery_id="delivery-1")
		self.assertFalse(session.completed)
		self.assertEqual(_contents(session), ["hi"])

	def test_no_delivery_id_never_looks_for_a_marker(self):
		store = FakeStore([_user(1, "hi"), _doc("turn_completed", 2, content="", extra_data={"turn_uuid": ""})])
		from secator.ai.session import load
		self.assertFalse(load("s", store).completed)
		self.assertFalse(any(q.get("ai_type") == "turn_completed" for _, q in store.ops))

	def test_parked_prompts_expire_before_the_session_is_read(self):
		from secator.ai.session import load
		store = FakeStore([
			_user(1, "hi"),
			self._parked(2, "p2"), self._parked(3, "p1", ai_type="permission"),
			self._parked(4, "live", run_ended=False),            # a live run is polling it
			self._parked(5, "done", status="answered", answer="yes"),  # answered after its run ended
			self._parked(6, "p3", session="other"),
		])
		session = load("s", store)
		self.assertEqual({d["extra_data"]["prompt_uuid"]: d["status"] for d in store.docs if "extra_data" in d}, {
			"p2": "timed_out", "p1": "timed_out", "live": "pending", "done": "answered", "p3": "pending"})
		# One update per prompt, each still conditional on the prompt being pending and parked.
		updates = [q for op, q in store.ops if op == "update"]
		self.assertEqual([q["extra_data.prompt_uuid"] for q in updates], ["p1", "p2"])
		for query in updates:
			self.assertEqual((query["status"], query["extra_data.run_ended"]), ("pending", True))
		read = store.ops.index(("search", {"_type": "ai", "_context.session_id": "s"}))
		self.assertTrue(all(store.ops.index(("update", q)) < read for q in updates))
		self.assertEqual(session.answer, "yes")

	def test_failed_expiry_does_not_stop_the_load(self):
		from secator.ai.session import load

		class ReadOnlyStore(FakeStore):
			def update(self, query, update):
				raise RuntimeError("read only")
		store = ReadOnlyStore([_user(1, "hi"), self._parked(2, "p1")])
		session = load("s", store)
		self.assertEqual(_contents(session), ["hi"])
		self.assertEqual(store.docs[1]["status"], "pending")


class TestLoadSaved(unittest.TestCase):
	"""A session picked from the local listing: its store docs, else the history saved next to them."""

	def setUp(self):
		self.folder = Path(tempfile.mkdtemp(prefix="secator-test-saved-"))
		self.addCleanup(shutil.rmtree, self.folder, True)
		self.history_path = self.folder / "history.json"
		self.saved_messages = [
			{"role": "system", "content": "sys"},
			{"role": "user", "content": "look at [HOST:aaaaaaaaaaaa]"},
			{"role": "assistant", "content": "ok"},
		]
		self.history_path.write_text(json.dumps(self.saved_messages))

	def _map(self, session, placeholder, value, timestamp=1):
		return _doc("pii_map", timestamp, session=session, content="", extra_data={
			"pii_map": {placeholder: value}, "hash_map": {placeholder[6:-1]: value}})

	def _load(self, docs, **saved):
		from secator.ai.session import load
		return load("this-run", FakeStore(docs), saved={"history_path": str(self.history_path), **saved})

	def test_store_docs_of_the_saved_session_id(self):
		docs = [_user(1, "stored turn", session="PRIOR"), _user(1, "of this run", session="this-run"),
		        self._map("PRIOR", "[HOST:aaaaaaaaaaaa]", "a.example.com")]
		session = self._load(docs, session_id="PRIOR")
		self.assertTrue(session.found)
		self.assertEqual(_contents(session), ["stored turn"])
		self.assertEqual(session.pii_map, {"[HOST:aaaaaaaaaaaa]": "a.example.com"})

	def test_history_file_when_the_store_has_no_doc_of_it(self):
		session = self._load([_user(1, "of this run", session="this-run")], session_id="PRIOR")
		self.assertTrue(session.found)
		self.assertEqual(session.history.messages, self.saved_messages)

	def test_history_file_of_a_session_without_id_never_reads_this_run_docs(self):
		session = self._load([_user(1, "of this run", session="this-run")], session_id="")
		self.assertEqual(session.history.messages, self.saved_messages)
		self.assertEqual((session.mode, session.answer, session.approvals), ('', '', []))

	def test_maps_of_the_store_session_id(self):
		docs = [self._map("OLD", "[HOST:aaaaaaaaaaaa]", "a.example.com"),
		        self._map("ELSE", "[HOST:bbbbbbbbbbbb]", "b.example.com")]
		session = self._load(docs, store_session_id="OLD")
		self.assertEqual(session.pii_map, {"[HOST:aaaaaaaaaaaa]": "a.example.com"})
		self.assertEqual(session.hash_map, {"aaaaaaaaaaaa": "a.example.com"})

	def test_maps_of_the_whole_workspace_when_the_id_is_unknown(self):
		docs = [self._map("OLD", "[HOST:aaaaaaaaaaaa]", "a.example.com", timestamp=2),
		        self._map("ELSE", "[HOST:bbbbbbbbbbbb]", "b.example.com", timestamp=1)]
		for saved in ({}, {"store_session_id": ""}):
			session = self._load(docs, **saved)
			self.assertEqual(session.pii_map, {
				"[HOST:aaaaaaaaaaaa]": "a.example.com", "[HOST:bbbbbbbbbbbb]": "b.example.com"})

	def test_unreachable_store_still_resumes_from_the_file(self):
		from secator.ai.session import load
		session = load("this-run", _DownStore(), saved={"history_path": str(self.history_path), "session_id": "PRIOR"})
		self.assertTrue(session.found)
		self.assertEqual(session.history.messages, self.saved_messages)
		self.assertEqual(session.pii_map, {})

	def test_unreadable_history_file_is_not_found(self):
		for content in ("{not json", '{"a": 1}'):
			self.history_path.write_text(content)
			session = self._load([])
			self.assertFalse(session.found)
			self.assertEqual(session.history.messages, [])
		self.history_path.unlink()
		self.assertFalse(self._load([]).found)


class TestRemoteResumeBranch(unittest.TestCase):
	"""The remote channel resumes from the store docs of its session, or starts a fresh conversation."""

	def _make_task(self, prior_docs, backend_name="mongodb"):
		task = _make_loop_task(mode="auto", subagent=False)
		# What the branch reads
		task.interactive = "remote"
		task.session_id = "sess-123"
		task.session_name = ""
		task.mode = "chat"
		task.model = "gpt-4o"
		task.encryptor = NullEncryptor()
		task.context = {"workspace_id": "ws1", "drivers": ["mongodb"]}
		task.run_opts = {"prompt": "Tell me about this workspace"}
		# An existing dir short-circuits the reports_folder property (no dir creation)
		task._reports_folder = tempfile.mkdtemp(prefix="secator-test-")
		task.backend = MagicMock()
		task.debug = MagicMock()
		engine = FakeStore(prior_docs, name=backend_name)
		task._get_query_engine = MagicMock(return_value=engine)
		return task, engine

	def _run_resume(self, task):
		"""What the branch yielded, and whether it handled the run."""
		return _drain(task._maybe_resume_remote())

	def test_fresh_when_no_prior_docs(self):
		task, engine = self._make_task(prior_docs=[])
		_, handled = self._run_resume(task)
		self.assertFalse(handled)

	@patch("secator.tasks.ai.get_system_prompt", return_value="SYS")
	def test_restores_when_prior_docs(self, mock_sys):
		task, engine = self._make_task(prior_docs=[_user(1, "hi", session="sess-123")])
		task._detect_mode = MagicMock()
		task._run_loop = MagicMock(return_value=iter([]))
		_, handled = self._run_resume(task)
		self.assertTrue(handled)
		self.assertEqual([(m["role"], m["content"]) for m in task.history.messages], [
			("system", "SYS"), ("user", "hi"), ("user", "Tell me about this workspace")])
		self.assertEqual(task.history.model, "gpt-4o")
		task._run_loop.assert_called_once()

	@patch("secator.tasks.ai.get_system_prompt", return_value="SYS")
	def test_warns_on_non_mongo_backend(self, mock_sys):
		from secator.output_types import Warning as WarningType
		task, engine = self._make_task(prior_docs=[_user(1, "hi", session="sess-123")], backend_name="local")
		task._detect_mode = MagicMock()
		task._run_loop = MagicMock(return_value=iter([]))
		items, _ = self._run_resume(task)
		warnings = [i for i in items if isinstance(i, WarningType)]
		self.assertTrue(any("remote" in w.message for w in warnings))

	@patch("secator.tasks.ai.get_system_prompt", return_value="SYS")
	def test_resume_seeds_last_mode_for_auto_session(self, mock_sys):
		"""An auto session resumes in the mode it was last in, so detection cannot silently
		drop it back to the default of a fresh run."""
		task, engine = self._make_task(prior_docs=[
			_user(1, "hi", session="sess-123"),
			_assistant(2, "hello", session="sess-123", mode="chat"),
			_assistant(3, "scanning", session="sess-123", mode="scan"),
		])
		task.mode_is_auto = True
		task.mode = "chat"  # the default of a fresh run
		task._detect_mode = MagicMock()  # isolate the seed from detection
		task._run_loop = MagicMock(return_value=iter([]))
		self._run_resume(task)
		self.assertEqual(task.mode, "scan")
		self.assertTrue(task.mode_is_auto)

	@patch("secator.tasks.ai.get_system_prompt", return_value="SYS")
	def test_resume_restores_the_pin(self, mock_sys):
		"""A mode the user chose stays chosen on resume: it is not detected again."""
		task, engine = self._make_task(prior_docs=[
			_user(1, "hi", session="sess-123"),
			_assistant(2, "scanning", session="sess-123", mode="scan"),
			_assistant(9, "chatting", session="sess-123", mode="chat", _context={"ai_mode_is_auto": False}),
		])
		task.mode_is_auto = True
		task.mode = "scan"
		task._detect_mode = MagicMock()
		task._run_loop = MagicMock(return_value=iter([]))
		self._run_resume(task)
		self.assertEqual(task.mode, "chat")
		self.assertFalse(task.mode_is_auto)
		self.assertIs(task.context["ai_mode_is_auto"], False)


class TestTurnIdempotency(unittest.TestCase):
	"""A delivery that already ran to its end is not replayed (no tool run again, no tokens billed
	again); one that did not finish still resumes and runs."""

	def _make_task(self, marker_docs, prior_docs, celery_id="turn-abc"):
		task = _make_loop_task(mode="auto", subagent=False)
		task.interactive = "remote"
		task.session_id = "sess-123"
		task.session_name = ""
		task.mode = "chat"
		task.model = "gpt-4o"
		task.encryptor = NullEncryptor()
		task.context = {"workspace_id": "ws1", "drivers": ["mongodb"], "celery_id": celery_id}
		task.context["ai_tokens"] = 0
		task.run_opts = {"prompt": "continue"}
		task._reports_folder = tempfile.mkdtemp(prefix="secator-test-")
		task.backend = MagicMock()
		task.debug = MagicMock()
		engine = FakeStore(marker_docs + prior_docs)
		task._get_query_engine = MagicMock(return_value=engine)
		return task, engine

	def _drive(self, task):
		return _drain(task._maybe_resume_remote())[1]

	def test_completed_turn_short_circuits_without_replay(self):
		task, engine = self._make_task(
			marker_docs=[_doc("turn_completed", 2, session="sess-123", extra_data={"turn_uuid": "turn-abc"})],
			prior_docs=[_user(1, "hi", session="sess-123")],
		)
		task._run_loop = MagicMock(return_value=iter([]))
		history = task.history
		handled = self._drive(task)
		self.assertTrue(handled)                         # handled, as nothing to do
		task._run_loop.assert_not_called()               # no tool run again
		self.assertIs(task.history, history)             # the conversation was not even read
		self.assertEqual([op for op, _ in engine.ops], ["search"])
		self.assertEqual(task.context["ai_tokens"], 0)   # nothing billed again

	@patch("secator.tasks.ai.get_system_prompt", return_value="SYS")
	def test_incomplete_turn_still_resumes(self, mock_sys):
		task, engine = self._make_task(marker_docs=[], prior_docs=[_user(1, "hi", session="sess-123")])
		task._detect_mode = MagicMock()
		task._run_loop = MagicMock(return_value=iter([]))
		task._mark_turn_completed = MagicMock()
		handled = self._drive(task)
		self.assertTrue(handled)
		self.assertIn({"role": "user", "content": "hi"}, task.history.messages)
		task._run_loop.assert_called_once()
		task._mark_turn_completed.assert_called_once()

	def test_mark_turn_completed_persists_marker(self):
		"""_mark_turn_completed persists exactly one turn_completed Ai stamped with
		the celery_id turn_uuid; it is a no-op off the remote channel."""
		from secator.output_types import Ai

		task, engine = self._make_task(marker_docs=[], prior_docs=[])
		persisted = []
		task.add_result = lambda item, **kw: persisted.append(item)

		task._mark_turn_completed()
		self.assertEqual(len(persisted), 1)
		marker = persisted[0]
		self.assertIsInstance(marker, Ai)
		self.assertEqual(marker.ai_type, "turn_completed")
		self.assertEqual(marker.extra_data.get("turn_uuid"), "turn-abc")

		# Local channel: no marker persisted (redelivery is a remote concern).
		persisted.clear()
		task.interactive = "local"
		task._mark_turn_completed()
		self.assertEqual(persisted, [])


class TestFastDetectMode(unittest.TestCase):
	"""D4: the deterministic mode fast-path skips the intent LLM round-trip for
	unambiguous prompts, while ambiguous ones still fall back to the LLM."""

	def test_fast_detect_mode_pure(self):
		from secator.tasks.ai import fast_detect_mode
		self.assertEqual(fast_detect_mode("scan the target"), "scan")
		self.assertEqual(fast_detect_mode("summarize the findings"), "chat")
		self.assertEqual(fast_detect_mode(""), "chat")
		# exploit-ish IMPERATIVE → defer to LLM (no behavior change for those)
		self.assertIsNone(fast_detect_mode("write an exploit for this CVE-2024-1234"))
		self.assertIsNone(fast_detect_mode("exploit the redis CVE"))
		# imperative verb wins over discovery framing → still defer (may exploit)
		self.assertIsNone(fast_detect_mode("exploit the top 3 vulnerabilities"))
		# DISCOVERY framing that only MENTIONS exploit/vulns → chat (summarize + STOP,
		# never auto-exploit a live target). Regression: this auto-exploited.
		self.assertEqual(fast_detect_mode("find the top 3 exploitable vulnerabilities"), "chat")
		self.assertEqual(fast_detect_mode("which CVEs are exploitable?"), "chat")
		self.assertEqual(fast_detect_mode("list the exploitable vulnerabilities"), "chat")
		# inflected words are NOT the imperative verb (word-boundary match)
		self.assertEqual(fast_detect_mode("summarize how the server was compromised and list vulnerabilities"), "chat")
		# mixed discovery + scan/active intent → defer (chat can't run task/workflow)
		self.assertIsNone(fast_detect_mode("find vulnerabilities and scan the target"))
		# conflicting cues → ambiguous → defer to LLM
		self.assertIsNone(fast_detect_mode("scan and explain the results"))
		# no cues → ambiguous → defer to LLM
		self.assertIsNone(fast_detect_mode("please handle the situation"))

	def test_exploit_mode_can_stop(self):
		"""exploit mode must be able to end-and-ask (stop), not only run to its cap."""
		from secator.ai.prompts import get_mode_config, tool_matches_mode
		self.assertTrue(tool_matches_mode("stop", get_mode_config("exploit")["tools"]))

	def _make_task(self, prompt, mode=""):
		task = _make_loop_task(mode="auto", subagent=False)
		task.mode = mode
		# Mirror _resolve_opts: empty/"auto" opt -> auto-detect; a concrete mode -> hard-set.
		task.mode_is_auto = mode in ("", "auto")
		task.prompt = prompt
		task.intent_model = "intent-model"
		task.model = "main-model"
		task.api_base = None
		task.api_key = None
		task.max_iterations = 10
		task.is_subagent = False
		task.backend = MagicMock()
		task._reports_folder = tempfile.mkdtemp(prefix="secator-test-")
		task._account_usage = MagicMock()
		task.encryptor = NullEncryptor()
		return task

	def _patches(self):
		return (
			patch("secator.tasks.ai.get_system_prompt", return_value="SYS"),
			patch("secator.tasks.ai.build_tool_schemas", return_value=[]),
			patch("secator.tasks.ai.get_mode_config", return_value={"max_iterations": 5}),
		)

	def test_fast_path_resolves_without_llm(self):
		"""Unambiguous prompt → mode set deterministically, call_llm untouched."""
		task = self._make_task("scan the target")
		p_sys, p_tools, p_cfg = self._patches()
		with p_sys, p_tools, p_cfg, patch("secator.tasks.ai.call_llm") as mock_llm:
			task._detect_mode()
		mock_llm.assert_not_called()
		self.assertEqual(task.mode, "scan")

	def test_ambiguous_falls_back_to_llm(self):
		"""Conflicting cues → the LLM classifier still runs and decides."""
		task = self._make_task("scan and explain the results")
		p_sys, p_tools, p_cfg = self._patches()
		p_prompt = patch("secator.tasks.ai.load_prompt", return_value="SELECT")
		p_llm = patch("secator.tasks.ai.call_llm", return_value={"content": "chat", "usage": {}})
		with p_sys, p_tools, p_cfg, p_prompt, p_llm as mock_llm:
			task._detect_mode()
		mock_llm.assert_called_once()
		self.assertEqual(mock_llm.call_args[0][1], "intent-model")  # uses intent_model
		self.assertEqual(task.mode, "chat")

	def test_hardset_mode_is_sticky_even_with_force(self):
		"""A hard-set (user-pinned) mode never re-detects — not without force, and NOT
		with force. A chat session can't silently escalate into scan, even on a prompt
		whose fast-path cue is scan. (force is now vestigial for a pinned mode.)"""
		task = self._make_task("scan the target", mode="chat")  # mode_is_auto=False
		p_sys, p_tools, p_cfg = self._patches()
		p_fast = patch("secator.tasks.ai.fast_detect_mode")
		with p_sys, p_tools, p_cfg, patch("secator.tasks.ai.call_llm") as mock_llm, p_fast as mock_fast:
			task._detect_mode()
			task._detect_mode(force=True)
		self.assertEqual(task.mode, "chat")       # stayed chat both times
		mock_llm.assert_not_called()
		mock_fast.assert_not_called()             # pinned mode is never classified

	def test_auto_mode_redetects_each_call(self):
		"""An auto session (mode_is_auto=True) re-classifies the prompt every call, so the
		mode follows the conversation instead of sticking to a prior value."""
		task = self._make_task("scan the target", mode="")  # auto
		task.mode = "chat"  # a prior turn had resolved to chat
		p_sys, p_tools, p_cfg = self._patches()
		with p_sys, p_tools, p_cfg, patch("secator.tasks.ai.call_llm") as mock_llm:
			task._detect_mode()
		self.assertEqual(task.mode, "scan")     # fast-path re-detected, not stuck on chat
		mock_llm.assert_not_called()


class TestSessionIdStampedOnContext(unittest.TestCase):
	"""_init_options writes the resolved session_id back onto self.context.

	Every persisted item copies self.context into its `_context` (Runner._process_item),
	so this is what makes `prompt`/`response` docs queryable by `_context.session_id`
	(the session load and the remote poll both key on it). Without the stamp a
	locally-resolved session_id (str(self.id)/session_name) leaves the transcript turns
	unqueryable and a remote resume restores an empty history.
	"""

	def _drive_init(self, context):
		"""A real runner on the remote channel whose options were resolved from `context`."""
		return _make_loop_task(mode="chat", subagent=False, interactive="remote", context=context)

	def test_stamped_when_locally_derived(self):
		"""No session_id anywhere -> falls back to str(self.id) AND is written to context."""
		task = self._drive_init(context={"workspace_id": "ws1"})
		self.assertEqual(task.session_id, str(task.id))
		self.assertEqual(task.context["session_id"], str(task.id))

	def test_supplied_session_id_preserved(self):
		"""A dispatcher-supplied context session_id is kept and remains the stamped value."""
		task = self._drive_init(context={"workspace_id": "ws1", "session_id": "sess-abc"})
		self.assertEqual(task.session_id, "sess-abc")
		self.assertEqual(task.context["session_id"], "sess-abc")

	def test_stamp_matches_restore_query_key(self):
		"""The stamped context key is exactly what restore/poll query (`_context.session_id`)."""
		task = self._drive_init(context={})
		# Simulate the generic per-item context copy (Runner._process_item does self.context.copy()).
		item_context = dict(task.context)
		self.assertEqual(item_context.get("session_id"), task.session_id)


class TestLocalResume(unittest.TestCase):
	"""`--resume` of a local run: the picked session is loaded, and its id adopted when it has one."""

	def _make_task(self, model="gpt-4o"):
		from secator.tasks.ai import ai

		task = ai([], print_item=False, print_line=False, print_cmd=False)
		task._view = lambda *a, **kw: []  # results property reads _view()
		task.run_opts = {"resume": True}
		task.sync = True
		task._reports_folder = tempfile.mkdtemp(prefix="secator-test-")
		task.context = {"workspace_id": "ws1"}
		task.workspace_name = "ws1"
		task.debug = MagicMock()

		opt_values = {
			"resume": True, "subagent": False, "model": model, "intent_model": "im",
			"api_base": None, "api_key": "k", "sensitive": False, "mode": "",
			"max_tokens_total": 100000, "max_workers": 1, "max_iterations": 10,
			"temperature": 0.7, "context_warnings": True, "async_tasks": False,
			"dangerous": False, "interactive": "local",
		}
		task.get_opt_value = lambda key: opt_values.get(key)
		engine = FakeStore()
		task._get_query_engine = MagicMock(return_value=engine)

		# Declining the "what's next?" prompt right after the resume block ends the run:
		# the loop itself is out of scope.
		task._prompt_and_redetect = MagicMock(return_value=None)
		task._save_history = MagicMock()
		task._persist_pii_map = MagicMock()
		return task, engine

	def _session(self, session_id="PRIOR", **fields):
		folder = tempfile.mkdtemp(prefix="secator-test-prior-")
		self.addCleanup(shutil.rmtree, folder, True)
		return {"name": "prior chat", "prompt": "scan the target", "mtime": 1700000000, "targets": [],
		        "folder": folder, "session_id": session_id, **fields}

	def _loaded(self, found=True):
		from secator.ai.history import ChatHistory
		from secator.ai.session import Session
		history = ChatHistory()
		history.add_user("scan the target")
		return Session(history=history, found=found, pii_map={"[HOST:aaaaaaaaaaaa]": "a.example.com"})

	def _yield(self, task, backend=None):
		"""Run the task with a console backend (or ``backend``); the items it yielded."""
		if backend is None:
			backend = MagicMock()
			backend.owns_display = False
		with contextlib.ExitStack() as stack:
			for p in (
				patch('secator.tasks.ai.PermissionEngine'),
				patch('secator.tasks.ai.create_backend', return_value=backend),
				patch('secator.tasks.ai.get_system_prompt', return_value='SYS'),
				patch('secator.tasks.ai.build_tool_schemas', return_value=[]),
			):
				stack.enter_context(p)
			return list(task.yielder())

	def _display_backend(self, answer=lambda choices: choices[0]):
		backend = MagicMock()
		backend.owns_display = True
		backend.ask_user.side_effect = lambda question, choices, *a, **k: {"answer": answer(choices)}
		return backend

	@patch('secator.tasks.ai.print_session_results')
	@patch('secator.tasks.ai.show_session_picker')
	@patch('secator.tasks.ai.load')
	def test_resume_adopts_the_session_id_and_loads_its_store_docs(self, mock_load, mock_picker, mock_print):
		mock_picker.return_value = picked = self._session("PRIOR-SESSION")
		mock_load.return_value = loaded = self._loaded()
		task, engine = self._make_task()
		self._yield(task)
		# The docs this run adds continue the same session.
		self.assertEqual(task.session_id, "PRIOR-SESSION")
		self.assertEqual(task.context["session_id"], "PRIOR-SESSION")
		mock_load.assert_called_once()
		args, kwargs = mock_load.call_args
		self.assertEqual(args[0], "PRIOR-SESSION")
		self.assertIs(args[1], engine)
		self.assertIs(kwargs["saved"], picked)
		self.assertIs(task.history, loaded.history)
		self.assertEqual([m["role"] for m in task.history.messages], ["system", "user"])
		self.assertEqual(task.encryptor.pii_map, loaded.pii_map)
		mock_print.assert_called_once_with(picked)  # the earlier conversation stays visible on the console
		task._persist_pii_map.assert_not_called()

	@patch('secator.tasks.ai.print_session_results')
	@patch('secator.tasks.ai.show_session_picker')
	@patch('secator.tasks.ai.load')
	def test_session_without_id_keeps_this_run_id(self, mock_load, mock_picker, mock_print):
		"""A session saved without a session id (absent or empty) is loaded from its history file:
		the run keeps its own id, and stores the placeholder map under it for the next resume."""
		for picked in (self._session(""), {k: v for k, v in self._session().items() if k != "session_id"}):
			mock_picker.return_value = picked
			mock_load.reset_mock()
			mock_load.return_value = loaded = self._loaded()
			task, engine = self._make_task()
			self._yield(task)
			self.assertNotEqual(task.session_id, "PRIOR")
			self.assertEqual(task.context.get("session_id"), task.session_id)
			mock_load.assert_called_once()
			self.assertEqual(mock_load.call_args.args[0], task.session_id)
			self.assertIs(mock_load.call_args.kwargs["saved"], picked)
			self.assertIs(task.history, loaded.history)
			self.assertEqual(task.encryptor.pii_map, loaded.pii_map)
			task._persist_pii_map.assert_called_once()

	@patch('secator.tasks.ai.show_session_picker')
	@patch('secator.tasks.ai.load')
	def test_session_that_cannot_be_loaded_is_an_error(self, mock_load, mock_picker):
		from secator.output_types import Error
		mock_picker.return_value = self._session()
		mock_load.return_value = self._loaded(found=False)
		task, engine = self._make_task()
		items = self._yield(task)
		self.assertEqual([i.message for i in items if isinstance(i, Error)], ["Failed to restore session."])
		task._prompt_and_redetect.assert_not_called()

	@patch('secator.tasks.ai.print_session_results')
	@patch('secator.tasks.ai.show_session_picker')
	@patch('secator.tasks.ai.load')
	def test_display_owning_backend_picks_through_the_backend(self, mock_load, mock_console_picker, mock_print):
		"""A front end that owns the display draws the session list itself: the console menu and
		the console replay would both write over it."""
		sessions = [self._session("OTHER", prompt="another chat"), self._session("PRIOR")]
		mock_load.return_value = self._loaded()
		backend = self._display_backend(answer=lambda choices: choices[1])
		task, engine = self._make_task()
		with patch('secator.tasks.ai.list_sessions', return_value=sessions):
			self._yield(task, backend)
		backend.ask_user.assert_called_once()
		question, choices = backend.ask_user.call_args.args[:2]
		self.assertEqual(len(choices), 2)
		self.assertTrue(backend.ask_user.call_args.kwargs["solo"])
		mock_console_picker.assert_not_called()
		mock_print.assert_not_called()
		self.assertEqual(task.session_id, "PRIOR")
		self.assertIs(mock_load.call_args.kwargs["saved"], sessions[1])
		# The findings source follows the adopted session id.
		on_session_calls = [c for c in backend.on_session.call_args_list if c.args[2] == "PRIOR"]
		self.assertEqual(len(on_session_calls), 1)

	@patch('secator.tasks.ai.load')
	def test_display_owning_backend_cancelled_pick_loads_nothing(self, mock_load):
		backend = self._display_backend(answer=lambda choices: None)
		task, engine = self._make_task()
		with patch('secator.tasks.ai.list_sessions', return_value=[self._session()]):
			self._yield(task, backend)
		backend.ask_user.assert_called_once()
		mock_load.assert_not_called()

	@patch('secator.tasks.ai.show_session_picker', return_value=None)
	@patch('secator.tasks.ai.list_sessions', return_value=[])
	def test_resume_lists_only_the_run_workspace_sessions(self, mock_list, mock_picker):
		"""The picker offers the sessions of the run's workspace (the active one, or -ws)."""
		task, _ = self._make_task()
		task.workspace_name = "wsB"
		self._yield(task)
		mock_list.assert_called_once_with(workspace="wsB")
		mock_picker.assert_called_once_with(sessions=[])

	@patch('secator.tasks.ai.list_sessions', return_value=[])
	def test_display_owning_backend_warns_when_no_sessions(self, mock_list):
		"""Without a console, "nothing to resume" is a Warning item, and nothing is asked."""
		from secator.output_types import Warning as WarningItem
		backend = self._display_backend()
		task, engine = self._make_task()
		items = self._yield(task, backend)
		backend.ask_user.assert_not_called()
		warnings = [i for i in items if isinstance(i, WarningItem)]
		self.assertEqual(len(warnings), 1)
		self.assertIn("No previous AI sessions", warnings[0].message)


# A minimal resumable conversation (list_sessions skips histories with no user/assistant turn).
_ONE_TURN_HISTORY = [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}]


class TestListSessionsSurfacesSessionId(unittest.TestCase):
	"""list_sessions() must surface each session's session_id (read from its
	report.json ai docs' `_context.session_id`, first non-empty) so the local
	resume branch has something to adopt."""

	def _write_session(self, tmp_root, ai_items, info=None):
		import json as _json
		from pathlib import Path

		task_dir = Path(tmp_root) / 'ws1' / 'tasks' / 'task1'
		task_dir.mkdir(parents=True)
		# a non-empty conversation: an empty history is not resumable and is skipped
		(task_dir / 'history.json').write_text(_json.dumps(_ONE_TURN_HISTORY))
		report = {"info": info or {}, "results": {"ai": ai_items}}
		(task_dir / 'report.json').write_text(_json.dumps(report))
		return str(task_dir / 'history.json')

	@patch('secator.ai.session.glob.glob')
	def test_list_sessions_includes_session_id(self, mock_glob):
		from secator.ai.session import list_sessions

		tmp_root = tempfile.mkdtemp(prefix="secator-test-reports-")
		history_path = self._write_session(tmp_root, [
			{"ai_type": "prompt", "content": "hello", "_context": {"session_name": "hi", "session_id": "SESSION-XYZ"}},
			{"ai_type": "response", "content": "hi there", "_context": {"session_id": "SESSION-XYZ"}},
		])
		mock_glob.return_value = [history_path]

		sessions = list_sessions()

		self.assertEqual(len(sessions), 1)
		self.assertEqual(sessions[0]["session_id"], "SESSION-XYZ")

	@patch('secator.ai.session.glob.glob')
	def test_list_sessions_session_id_falls_back_to_first_non_empty(self, mock_glob):
		"""The prompt doc itself may carry no session_id (pre-stamp docs); scan
		ALL ai docs and take the first non-empty one, not just the prompt doc."""
		from secator.ai.session import list_sessions

		tmp_root = tempfile.mkdtemp(prefix="secator-test-reports-")
		history_path = self._write_session(tmp_root, [
			{"ai_type": "prompt", "content": "hello", "_context": {}},
			{"ai_type": "response", "content": "hi there", "_context": {"session_id": "SESSION-ABC"}},
		])
		mock_glob.return_value = [history_path]

		sessions = list_sessions()

		self.assertEqual(sessions[0]["session_id"], "SESSION-ABC")

	@patch('secator.ai.session.glob.glob')
	def test_list_sessions_session_id_empty_when_absent(self, mock_glob):
		from secator.ai.session import list_sessions

		tmp_root = tempfile.mkdtemp(prefix="secator-test-reports-")
		history_path = self._write_session(tmp_root, [
			{"ai_type": "prompt", "content": "hello", "_context": {}},
		])
		mock_glob.return_value = [history_path]

		sessions = list_sessions()

		self.assertEqual(sessions[0]["session_id"], '')


class TestListSessionsLegacyDiscovery(unittest.TestCase):
	"""list_sessions() must surface a session whose report has NO `ai` results
	(legacy sessions: history.json exists, report.results.ai is empty, no stamped
	session_id). Regression for resume reporting "No previous AI sessions found"
	for such sessions. It resumes via the legacy history replay (empty session_id)."""

	def _write(self, tmp_root, *, report_name='report.json', results_ai=None, info=None, history=None):
		import json as _json
		from pathlib import Path
		task_dir = Path(tmp_root) / 'ws1' / 'tasks' / 'task1'
		task_dir.mkdir(parents=True)
		(task_dir / 'history.json').write_text(history if history is not None else _json.dumps(_ONE_TURN_HISTORY))
		if report_name:
			report = {"info": info or {}, "results": {"ai": results_ai if results_ai is not None else []}}
			(task_dir / report_name).write_text(_json.dumps(report))
		return str(task_dir / 'history.json')

	@patch('secator.ai.session.glob.glob')
	def test_legacy_session_with_empty_ai_results_is_listed(self, mock_glob):
		from secator.ai.session import list_sessions
		tmp_root = tempfile.mkdtemp(prefix="secator-test-reports-")
		history_path = self._write(
			tmp_root,
			results_ai=[],
			info={"targets": ["pentest-ground.com"], "run_opts": {"prompt": "Run a pentest"}},
		)
		mock_glob.return_value = [history_path]
		sessions = list_sessions()
		self.assertEqual(len(sessions), 1)
		self.assertEqual(sessions[0]["session_id"], '')
		self.assertEqual(sessions[0]["prompt"], "Run a pentest")  # fell back to run_opts.prompt
		self.assertEqual(sessions[0]["targets"], ["pentest-ground.com"])

	@patch('secator.ai.session.glob.glob')
	def test_prompt_falls_back_to_first_user_message_in_history(self, mock_glob):
		from secator.ai.session import list_sessions
		tmp_root = tempfile.mkdtemp(prefix="secator-test-reports-")
		history = '[{"role": "system", "content": "sys"}, {"role": "user", "content": "do the thing"}]'
		history_path = self._write(tmp_root, results_ai=[], info={}, history=history)
		mock_glob.return_value = [history_path]
		sessions = list_sessions()
		self.assertEqual(sessions[0]["prompt"], "do the thing")

	@patch('secator.ai.session.glob.glob')
	def test_report_ai_json_filename_is_found(self, mock_glob):
		from secator.ai.session import list_sessions
		tmp_root = tempfile.mkdtemp(prefix="secator-test-reports-")
		history_path = self._write(
			tmp_root, report_name='report_ai.json', results_ai=[],
			info={"run_opts": {"prompt": "from report_ai"}},
		)
		mock_glob.return_value = [history_path]
		sessions = list_sessions()
		self.assertEqual(len(sessions), 1)
		self.assertEqual(sessions[0]["prompt"], "from report_ai")


class TestAddAssistantToHistory(unittest.TestCase):
	"""_add_assistant_to_history must build + append the litellm message to chat
	history AND return that exact dict, so the caller (the response emission in
	_run_loop) can persist it verbatim via Ai.message — including tool-call-only
	turns that carry no text content (today's `if content:` gate silently drops
	those turns; emitting on this returned message fixes that).
	"""

	def _make_task(self, encryptor=NullEncryptor()):
		task = _make_loop_task(mode="auto", subagent=False)
		task.encryptor = encryptor
		return task

	def test_add_assistant_returns_message_with_tool_calls(self):
		task = self._make_task()

		class TC:
			id = "call_1"

			class function:
				name = "run_task"
				arguments = '{"name":"nmap"}'

		msg = task._add_assistant_to_history(None, [TC])
		self.assertEqual(msg["role"], "assistant")
		self.assertEqual(msg["tool_calls"][0]["id"], "call_1")
		self.assertEqual(msg["tool_calls"][0]["function"]["name"], "run_task")
		self.assertTrue("content" not in msg or msg["content"] is None)
		# The returned dict is the exact one appended to history (same content).
		self.assertEqual(task.history.messages[-1], msg)

	def test_add_assistant_returns_message_text_only(self):
		task = self._make_task()
		msg = task._add_assistant_to_history("hello", [])
		self.assertEqual(msg, {"role": "assistant", "content": "hello"})
		self.assertEqual(task.history.messages[-1], msg)

	def test_cap_message_applies_to_returned_message(self):
		from secator.ai.history import cap_message, MAX_PERSISTED_MESSAGE_CHARS
		task = self._make_task()
		long_content = "x" * (MAX_PERSISTED_MESSAGE_CHARS + 500)
		msg = task._add_assistant_to_history(long_content, [])
		capped = cap_message(msg)
		self.assertLess(len(capped["content"]), len(long_content))
		self.assertTrue(capped["content"].endswith('…[capped]'))


class TestRunToolsPersistsToolResult(unittest.TestCase):
	"""_run_tools must emit a tool_result Ai (in addition to appending to
	self.history) for every tool message, so the tool turn round-trips through
	session restore. Drives the real _run_tools of a real runner; the tool's `run`
	is replaced to control the single collected result."""

	def _drive(self, tool_call, run=None, add_result=None, **opts):
		"""Run one tool call: (the runner, the items it yielded)."""
		task = _make_loop_task(context={"session_id": "sess-tool-result"}, **opts)
		if add_result:
			task.add_result = add_result
		with _tool_run(tool_call.function.name, run) if run else contextlib.nullcontext():
			yielded, _ = _drain(task._run_tools([tool_call], _runner_ctx(task)))
		return task, yielded

	def _tool_results(self, task, yielded):
		"""The tool messages of the history, and the tool_result docs that persist them."""
		from secator.output_types import Ai
		messages = [m for m in task.history.messages if m["role"] == "tool"]
		return messages, [r for r in yielded if isinstance(r, Ai) and r.ai_type == "tool_result"]

	def test_tool_result_ai_emitted_matching_tool_call_id_and_content(self):
		from secator.output_types import Ai

		def _shell_ok(call, ctx):
			# a `shell_output` is what the model reads back of a shell call
			yield Ai(content="ok", ai_type="shell_output")

		task, yielded = self._drive(_tc("run_shell", {"command": "echo hi"}, "tc_ok"), _shell_ok)
		messages, tool_result_ais = self._tool_results(task, yielded)

		# The tool result was appended to LLM-visible history exactly once.
		self.assertEqual([m["tool_call_id"] for m in messages], ["tc_ok"])

		# A matching tool_result Ai was yielded alongside the history append.
		self.assertEqual(len(tool_result_ais), 1)
		doc = tool_result_ais[0]
		self.assertEqual(doc.message["role"], "tool")
		self.assertEqual(doc.message["tool_call_id"], "tc_ok")
		self.assertEqual(doc.message["name"], messages[0]["name"])
		# Byte-exact: same (truncated+encrypted) string that went to history, no re-processing.
		self.assertEqual(doc.message["content"], messages[0]["content"])

	def test_tool_result_runner_id_from_group_result_context(self):
		"""For a runner tool (run_task/run_workflow) runner_id is pulled from the
		collected finding's own _context.<type>_id (stamped by the persistence hooks),
		NOT from self.context. Non-runner tools (e.g. run_shell) get no runner_id."""
		from secator.output_types import Tag

		def _task_with_id(call, ctx):
			yield Tag(name="t", match="m", value="v", _context={"task_id": "task-xyz"})

		# The runner's own add_result re-stamps what it adds with its own task id: kept out of this test.
		task, yielded = self._drive(
			_tc("run_task", {"name": "nmap", "targets": ["10.0.0.1"]}, "tc_runner"), _task_with_id,
			add_result=lambda item, **kw: None)
		messages, tool_result_ais = self._tool_results(task, yielded)

		self.assertEqual(len(tool_result_ais), 1)
		self.assertEqual(tool_result_ais[0].extra_data.get("runner_id"), "task-xyz")
		self.assertEqual(tool_result_ais[0].extra_data.get("runner_type"), "task")
		self.assertNotEqual(task.context.get("task_id"), "task-xyz")
		self.assertEqual((messages[0].get("_runner_id"), messages[0].get("_runner_type")), ("task-xyz", "task"))

	def test_tool_result_ai_emitted_on_error_paths(self):
		"""Malformed-JSON / unknown-tool / guardrail-denial error paths also emit a
		tool_result Ai, not just the success path."""
		task, yielded = self._drive(_tc("run_shell", "{not json", "tc_bad_json"))
		messages, tool_result_ais = self._tool_results(task, yielded)

		self.assertEqual([m["tool_call_id"] for m in messages], ["tc_bad_json"])
		self.assertEqual(len(tool_result_ais), 1)
		doc = tool_result_ais[0]
		self.assertEqual(doc.message["role"], "tool")
		self.assertEqual(doc.message["tool_call_id"], "tc_bad_json")
		self.assertEqual(doc.message["content"], messages[0]["content"])
		self.assertIn("malformed JSON arguments", messages[0]["content"])

	def test_guardrail_denial_emits_tool_result_not_warning(self):
		"""A guardrail denial (e.g. out-of-scope target) must surface the reason ONCE —
		the tool_result bubble the model reads — and NOT also yield a redundant Warning
		into the stream (which rendered the denial twice in a live front end)."""
		from secator.ai.tools.base import Denial
		from secator.output_types import Warning as WarningItem
		denial = "Target 64.130.50.49:22 is not in the allowed scope (reason: out_of_scope)"

		def _fake_authorize(call, ctx):
			if False:
				yield  # make it a generator
			return Denial(denial)

		with patch("secator.ai.tools.pipeline.authorize", _fake_authorize):
			task, yielded = self._drive(
				_tc("run_task", {"name": "httpx", "targets": ["64.130.50.49:22"]}, "tc_scope"), dangerous=False)
		messages, tool_results = self._tool_results(task, yielded)

		# Exactly one denial surfaced to the model, via the tool_result — no Warning.
		warnings = [i for i in yielded if isinstance(i, WarningItem)]
		self.assertEqual(len(tool_results), 1)
		self.assertIn("out_of_scope", tool_results[0].message["content"])
		self.assertEqual(tool_results[0].extra_data["blocked"], True)
		self.assertEqual(warnings, [])
		self.assertEqual([m["tool_call_id"] for m in messages], ["tc_scope"])


class TestSessionChoices(unittest.TestCase):
	"""One single-line choice per session, for a front end that draws the session list itself."""

	def _sessions(self):
		return [
			{"name": "recon", "prompt": "scan the target\nthen report", "mtime": 1700000000,
			 "targets": ["example.com"], "folder": "/w/ws1/tasks/ai/recon", "session_id": "s1"},
			{"name": "chat", "prompt": "chat about results", "mtime": 1700001000,
			 "targets": [], "folder": "/w/ws1/tasks/ai/chat", "session_id": "s2"},
		]

	def test_one_single_line_choice_per_session(self):
		from secator.ai.session import session_choices
		sessions = self._sessions()
		by_choice = session_choices(sessions, 200)
		choices = list(by_choice)
		self.assertEqual(len(choices), 2)
		self.assertIs(by_choice[choices[0]], sessions[0])
		self.assertIs(by_choice[choices[1]], sessions[1])
		self.assertIn("scan the target then report", choices[0])
		self.assertIn("example.com", choices[0])
		self.assertIn("no target", choices[1])
		self.assertTrue(all(c.startswith("> ") and "\n" not in c for c in choices))

	def test_no_sessions_no_choices(self):
		from secator.ai.session import session_choices
		self.assertEqual(session_choices([], 80), {})

	def test_choice_is_cut_to_the_width(self):
		from secator.ai.session import session_choices
		choices = list(session_choices(self._sessions(), 40))
		self.assertTrue(all(len(c) == 40 and c.endswith("…") for c in choices))

	def test_identical_labels_stay_distinct_and_map_to_their_session(self):
		from secator.ai.session import session_choices
		dup = [
			{"name": "x", "prompt": "same", "mtime": 1700000000, "targets": ["t"],
			 "folder": "/w/ws/tasks/ai/a", "session_id": "a"},
			{"name": "x", "prompt": "same", "mtime": 1700000000, "targets": ["t"],
			 "folder": "/w/ws/tasks/ai/b", "session_id": "b"},
		]
		by_choice = session_choices(dup, 200)
		self.assertEqual(len(by_choice), 2)
		self.assertEqual([s["session_id"] for s in by_choice.values()], ["a", "b"])


class TestListSessionsRobustness(unittest.TestCase):
	"""list_sessions() must never crash on a session folder without a report file (a run
	with no json driver that was interrupted before the end-of-run export) and must not
	offer sessions that hold no conversation (a run aborted before the first message)."""

	def setUp(self):
		self.tmp_root = tempfile.mkdtemp(prefix="secator-test-reports-")
		self.addCleanup(shutil.rmtree, self.tmp_root, True)

	def _write(self, name, history, report=None, mtime=None):
		import json as _json
		from pathlib import Path
		task_dir = Path(self.tmp_root) / 'ws1' / 'tasks' / name
		task_dir.mkdir(parents=True)
		hp = task_dir / 'history.json'
		hp.write_text(history if isinstance(history, str) else _json.dumps(history))
		if report is not None:
			(task_dir / 'report.json').write_text(_json.dumps(report))
		if mtime is not None:
			os.utime(hp, (mtime, mtime))
		return str(hp)

	@patch('secator.ai.session.glob.glob', return_value=[])
	def test_workspace_scopes_the_listing(self, mock_glob):
		from secator.ai.session import list_sessions
		list_sessions(workspace='wsA')
		self.assertTrue(mock_glob.call_args.args[0].endswith(os.path.join('wsA', 'tasks', '*', 'history.json')))
		list_sessions()
		self.assertTrue(mock_glob.call_args.args[0].endswith(os.path.join('*', 'tasks', '*', 'history.json')))

	def test_read_json_tolerates_none_and_missing_path(self):
		from secator.ai.session import _read_json
		self.assertIsNone(_read_json(None))
		self.assertIsNone(_read_json(''))
		self.assertIsNone(_read_json(os.path.join(self.tmp_root, 'nope.json')))
		self.assertIsNone(_read_json(self.tmp_root))  # a directory, not a file

	@patch('secator.ai.session.glob.glob')
	def test_session_without_report_file_is_listed(self, mock_glob):
		"""No report*.json next to the history (report_path would be None): listed, no crash."""
		from secator.ai.session import list_sessions
		mock_glob.return_value = [self._write('t1', _ONE_TURN_HISTORY + [{"role": "assistant", "content": "yo"}])]
		sessions = list_sessions()
		self.assertEqual(len(sessions), 1)
		self.assertEqual(sessions[0]['report_path'], '')
		self.assertEqual(sessions[0]['session_id'], '')
		self.assertEqual(sessions[0]['prompt'], 'hi')  # from the history itself
		self.assertEqual(sessions[0]['targets'], [])

	@patch('secator.ai.session.glob.glob')
	def test_empty_aborted_session_is_skipped(self, mock_glob):
		"""A history with no user/assistant turn (aborted before the first message) is not resumable."""
		from secator.ai.session import list_sessions
		mock_glob.return_value = [
			self._write('empty', '[]'),
			self._write('system_only', [{"role": "system", "content": "sys"}],
			            report={"info": {}, "results": {"ai": []}}),
			self._write('real', _ONE_TURN_HISTORY),
		]
		sessions = list_sessions()
		self.assertEqual([os.path.basename(s['folder']) for s in sessions], ['real'])

	@patch('secator.ai.session.glob.glob')
	def test_unreadable_history_or_report_is_skipped_not_raised(self, mock_glob):
		from secator.ai.session import list_sessions
		mock_glob.return_value = [
			self._write('corrupt_history', '{not json'),
			self._write('corrupt_report', _ONE_TURN_HISTORY, report=None),
			os.path.join(self.tmp_root, 'ws1', 'tasks', 'gone', 'history.json'),  # vanished file
		]
		# a report that is valid JSON but not an object
		with open(os.path.join(self.tmp_root, 'ws1', 'tasks', 'corrupt_report', 'report.json'), 'w') as f:
			f.write('[1, 2]')
		sessions = list_sessions()
		self.assertEqual([os.path.basename(s['folder']) for s in sessions], ['corrupt_report'])
		self.assertTrue(sessions[0]['report_path'].endswith('report.json'))

	@patch('secator.ai.session.glob.glob')
	def test_most_recent_first_and_capped(self, mock_glob):
		from secator.ai.session import list_sessions
		mock_glob.return_value = [
			self._write('old', _ONE_TURN_HISTORY, mtime=1000),
			self._write('new', _ONE_TURN_HISTORY, mtime=3000),
			self._write('mid', _ONE_TURN_HISTORY, mtime=2000),
		]
		sessions = list_sessions(max_sessions=2)
		self.assertEqual([os.path.basename(s['folder']) for s in sessions], ['new', 'mid'])

	def test_picker_uses_pre_listed_sessions(self):
		"""The task lists sessions once (under a loading status) and hands them to the picker."""
		from secator.ai.session import show_session_picker
		s = {'name': '', 'prompt': 'p', 'mtime': 0, 'targets': [], 'folder': '/x/tasks/1'}
		relisted = patch('secator.ai.session.list_sessions', side_effect=AssertionError('relisted'))
		with relisted, patch('secator.rich.InteractiveMenu') as menu:
			menu.return_value.show.return_value = (0, None)
			self.assertIs(show_session_picker(sessions=[s]), s)
			menu.return_value.show.return_value = (1, None)  # the "Cancel" entry
			self.assertIsNone(show_session_picker(sessions=[s]))
			menu.return_value.show.return_value = None
			self.assertIsNone(show_session_picker(sessions=[s]))

	@patch('secator.ai.session.glob.glob')
	def test_malformed_report_metadata_keeps_the_session(self, mock_glob):
		"""Non-dict info / run_opts / context / _context fall back to history-derived metadata."""
		from secator.ai.session import list_sessions
		report = {
			"info": {"run_opts": ["bad"], "context": "bad", "targets": "bad"},
			"results": {"ai": [{"ai_type": "prompt", "content": None, "_context": ["bad"]}, "junk"]},
		}
		mock_glob.return_value = [self._write('t1', _ONE_TURN_HISTORY, report=report)]
		sessions = list_sessions()
		self.assertEqual(len(sessions), 1)
		self.assertEqual(sessions[0]['prompt'], 'hi')
		self.assertEqual(sessions[0]['targets'], [])
		self.assertEqual(sessions[0]['store_session_id'], '')
		mock_glob.return_value = [self._write('t3', _ONE_TURN_HISTORY, report={"info": {"targets": ["a", 42]}})]
		self.assertEqual(list_sessions()[0]['targets'], [])   # non-string target: dropped, picker label safe
		mock_glob.return_value = [self._write('t2', _ONE_TURN_HISTORY, report={"info": "bad", "results": "bad"})]
		self.assertEqual([s['prompt'] for s in list_sessions()], ['hi'])

	@patch('secator.ai.session.glob.glob')
	def test_store_session_id_from_session_file_without_report(self, mock_glob):
		"""With no local report, the store identity comes from the session file saved with the
		history, so the resume can restore the session's placeholder map from any store."""
		from secator.ai.history import ChatHistory
		from secator.ai.session import SESSION_FILE, list_sessions, save
		folder = os.path.join(self.tmp_root, 'ws1', 'tasks', 't1')
		h = ChatHistory()
		h.messages = list(_ONE_TURN_HISTORY)
		save(h, folder, session_id='SID-1')
		self.assertTrue(os.path.isfile(os.path.join(folder, SESSION_FILE)))
		mock_glob.return_value = [os.path.join(folder, 'history.json')]
		sessions = list_sessions()
		self.assertEqual(sessions[0]['session_id'], '')   # no report: replayed from history
		self.assertEqual(sessions[0]['store_session_id'], 'SID-1')

	def test_print_session_results_tolerates_malformed_report(self):
		"""Report display is best-effort: a malformed report never keeps the saved history from loading."""
		from secator.ai.session import load, print_session_results
		hp = self._write('t1', _ONE_TURN_HISTORY)
		folder = os.path.dirname(hp)
		for bad in ('[1, 2]', '{"results": [1]}', '{"results": {"ai": "x", "url": [1, null]}}', '\xff\xfe'):
			rp = os.path.join(folder, 'report.json')
			with open(rp, 'w', encoding='latin-1') as f:
				f.write(bad)
			print_session_results({'report_path': rp})
			session = load('this-run', FakeStore(), saved={'report_path': rp, 'history_path': hp})
			self.assertEqual(session.history.messages, _ONE_TURN_HISTORY)


if __name__ == "__main__":
	unittest.main()
