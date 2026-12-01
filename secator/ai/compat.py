"""Read-side conversion of sessions stored by earlier versions. Nothing else knows their shapes."""
from secator.ai.history import STEER_PREFIX

# The end-of-turn prompt was a `follow_up` doc before it became `stopped`.
END_PROMPT_TYPES = ("stopped", "follow_up")
# ai_type -> (role, prefix) of the docs that were a turn before docs carried their message.
_TEXT_TURNS = {"prompt": ("user", ""), "response": ("assistant", ""), "steer": ("user", STEER_PREFIX)}


def transcript(docs, encryptor):
	"""Messages of a session whose docs carry no ``message``: its prompts, replies and steers, as text."""
	messages = []
	for doc in docs:
		role, prefix = _TEXT_TURNS.get(doc.get("ai_type"), (None, ""))
		# A subagent's handback is a reply to its parent's tool call, not a turn of the conversation.
		if role and doc.get("content") and "subagent_session_id" not in (doc.get("extra_data") or {}):
			messages.append({"role": role, "content": encryptor.encrypt(prefix + doc["content"])})
	return messages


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
