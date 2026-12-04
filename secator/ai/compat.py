"""Read-side conversion of sessions stored by earlier versions. Nothing else knows their shapes."""
import json

from secator.ai.history import STEER_PREFIX

# The end-of-turn prompt was a `follow_up` doc before it became `stopped`.
END_PROMPT_TYPES = ("stopped", "follow_up")
# ai_type -> (role, prefix) of the docs that were a turn before docs carried their message.
_TEXT_TURNS = {"prompt": ("user", ""), "response": ("assistant", ""), "steer": ("user", STEER_PREFIX)}


def message(doc, encryptor):
	"""The message of a doc stored without one (no ``message`` field at all): a prompt, a reply or a steer the
	run read, as text. None for any other doc."""
	role, prefix = _TEXT_TURNS.get(doc.get("ai_type"), (None, ""))
	if not role or doc.get("message") is not None or not doc.get("content"):
		return None
	# A subagent's handback is a reply to its parent's tool call, not a turn of the conversation; a steer nobody
	# read yet is read by the run.
	unread = doc["ai_type"] == "steer" and doc.get("status") != "consumed"
	if unread or "subagent_session_id" in (doc.get("extra_data") or {}):
		return None
	return {"role": role, "content": encryptor.encrypt(prefix + doc["content"])}


def repaired(message):
	"""A copy of a stored message a provider accepts: tool-call arguments that are not JSON (cut to the size
	limit by an earlier version) become a JSON object that holds them as text."""
	message = dict(message)
	if message.get("tool_calls"):
		message["tool_calls"] = [_with_json_arguments(call) for call in message["tool_calls"]]
	return message


def _with_json_arguments(call):
	arguments = (call.get("function") or {}).get("arguments")
	try:
		json.loads(arguments)
	except TypeError:
		return call
	except ValueError:
		return {**call, "function": {**call["function"], "arguments": json.dumps({"capped_arguments": arguments})}}
	return call


def report_path(folder):
	"""The report of a saved session: ``report.json``, or the ``report_<name>.json`` earlier versions wrote."""
	return next((p for p in [folder / "report.json", *sorted(folder.glob("report*.json"))] if p.is_file()), None)


def saved_maps(engine, session_id):
	"""Placeholder map docs of a session saved as a history file; of the whole workspace when its id is unknown."""
	query = {"_type": "ai", "ai_type": "pii_map"}
	if session_id:
		query["_context.session_id"] = session_id
	try:
		# A placeholder is a salted hash of its type and value: it stands for the same value in every session.
		return sorted(engine.search(query, include_internal=True) or [], key=lambda d: d.get("_timestamp") or 0)
	except Exception:  # noqa: BLE001 - without a map the run still works on new values
		return []
