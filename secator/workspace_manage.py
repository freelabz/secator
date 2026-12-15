# secator/workspace_manage.py
#
# The actions behind ``secator workspace manage``: tag duplicate findings, search and edit findings,
# search and delete runners. Reads and writes go through the workspace QueryEngine (or the driver's
# own routine for the same job), so every action works the same on the json, sqlite, mongodb and api
# drivers. The interactive frontend lives in ``secator.tui.workspace``.

import importlib
from datetime import datetime, timezone

import orjson

from secator.config import CONFIG
from secator.hooks._dedup import compute_duplicate_updates
from secator.output_types import FINDING_TYPES
from secator.output_types._base import load_output_types
from secator.query.json import match_query
from secator.query.search import search_to_query
from secator.workspace_migrate import hooks_driver, runner_key

# Finding types the editor lists: an ai record is a conversation, not a finding to triage.
EDITABLE_TYPES = {cls.get_name(): cls for cls in FINDING_TYPES if cls.get_name() != 'ai'}
# Statuses core sets on a vulnerability (any text is accepted).
VULN_STATUSES = ('EXPLOITED', 'EXPLOIT FAILED', 'FIXED')
# Most matches the finding picker lists for one search.
SEARCH_LIMIT = 500


def editable_fields(_type):
	"""Fields the editor can set on a finding type: the triage flags and tags it has, and the
	status of a vulnerability (other types' status is a scan result, not a triage state)."""
	cls = EDITABLE_TYPES.get(_type)
	if cls is None:
		return []
	names = cls.field_types()
	fields = [f for f in ('is_false_positive', 'is_acknowledged', 'tags') if f in names]
	return fields + ['status'] if _type == 'vulnerability' else fields


class WorkspaceManager:
	"""Manage the findings and runners of one workspace through a QueryEngine.

	Args:
		engine (QueryEngine): engine of the workspace.
		driver (str): its query backend ('local', 'sqlite', 'mongodb' or 'api').
		workspace_name (str): the workspace name (runner deletion locates local reports by name).
	"""

	def __init__(self, engine, driver, workspace_name):
		self.engine = engine
		self.driver = driver
		self.workspace_name = workspace_name

	def stats(self):
		"""Counts shown by the menu: findings (false positives included), false positives, findings
		tagged as duplicates, runners."""
		findings = {'_type': {'$in': list(EDITABLE_TYPES)}}
		# `_context.workspace_duplicate` is a protected field, stripped from a top-level query: nest it.
		return {
			'findings': self.engine.count(findings, scope_only=True),
			'false_positives': self.engine.count({**findings, 'is_false_positive': True}, scope_only=True),
			'duplicates': self.engine.count({'$and': [findings, {'_context.workspace_duplicate': True}]}, scope_only=True),
			'runners': len(self.engine.list_runners(workspace_id=self.engine.workspace_id)),
		}

	# ---------- duplicates ----------

	def tag_duplicates(self):
		"""Tag the workspace's untagged findings as duplicates or main findings, as the driver does
		after a run. Returns the number of findings newly tagged as duplicates."""
		exclude = CONFIG.addons.mongodb.duplicate_exclude_types
		hooks = importlib.import_module(f'secator.hooks.{hooks_driver(self.driver)}')
		native = getattr(hooks, 'tag_duplicates', None)
		if not native:
			return self._tag_duplicates(exclude)
		duplicates = {'$and': [{'_context.workspace_duplicate': True}]}
		before = self.engine.count(duplicates, scope_only=True)
		native(self.engine.workspace_id, exclude_types=exclude, max_items=-1)
		return self.engine.count(duplicates, scope_only=True) - before

	def _tag_duplicates(self, exclude_types):
		"""The drivers' duplicate tagging pass (see ``hooks.sqlite.tag_duplicates``), read and written
		through the query layer, for a driver without a routine of its own. Returns the number of
		findings tagged as duplicates.

		Raises:
			RuntimeError: some writes did not go through.
		"""
		def load(*clauses):
			query = {'$and': [{'_type': {'$nin': list(exclude_types)}}, *clauses]}
			return list(load_output_types(self.engine.search(query, scope_only=True)))
		baseline = load({'_tagged': True}, {'_context.workspace_duplicate': {'$ne': True}})
		untagged = load({'_tagged': {'$ne': True}})
		updates = compute_duplicate_updates(baseline, untagged, CONFIG.addons.mongodb.duplicate_main_copy_fields)
		# One write per distinct update: most findings get the same one (no duplicate, or tagged duplicate).
		groups = {}
		for uuid_, update in updates.items():
			key = orjson.dumps(update, default=str, option=orjson.OPT_SORT_KEYS)
			groups.setdefault(key, (update, []))[1].append(uuid_)
		tagged = missed = 0
		for update, uuids in groups.values():
			for i in range(0, len(uuids), 500):
				batch = uuids[i:i + 500]
				written = self.engine.update({'_uuid': {'$in': batch}}, {'$set': update})
				missed += len(batch) - written
				if update['_context.workspace_duplicate']:
					tagged += written
		if missed:
			raise RuntimeError(f'{missed} of {len(updates)} duplicate tagging writes failed ({tagged} duplicates tagged).')
		return tagged

	# ---------- findings ----------

	def search_findings(self, text='', limit=SEARCH_LIMIT):
		"""Findings matching search terms (``secator q`` syntax), false positives included.

		Raises:
			QuerySyntaxError: the search cannot be translated.
		"""
		clauses = [{'_type': {'$in': list(EDITABLE_TYPES)}}]
		query = search_to_query(text)
		if query:
			clauses.append(query)
		if CONFIG.runners.remove_duplicates:
			clauses.append({'_context.workspace_duplicate': {'$ne': True}})
		docs = self.engine.search({'$and': clauses}, limit=limit, scope_only=True)
		return sorted(docs, key=lambda d: d.get('_timestamp') or 0, reverse=True)

	def edit_findings(self, docs, changes=None, add_tags=(), remove_tags=(), note=''):
		"""Edit findings: set ``changes`` (field -> value) where the finding's type has the field, add
		and remove tags, attach a note. Updates the docs in place.

		Returns:
			tuple: (findings written, notes written).
		"""
		changes = changes or {}
		written = notes = 0
		for doc in docs:
			fields = editable_fields(doc.get('_type'))
			update = {k: v for k, v in changes.items() if k in fields}
			if 'tags' in fields and (add_tags or remove_tags):
				tags = [t for t in doc.get('tags') or [] if t not in remove_tags]
				tags += [t for t in add_tags if t not in tags]
				if tags != (doc.get('tags') or []):
					update['tags'] = tags
			if update and self.engine.update({'_uuid': doc['_uuid']}, {'$set': update}):
				doc.update(update)
				written += 1
			if note and fields:
				notes += self.add_note(doc, note)
		return written, notes

	def add_note(self, doc, body):
		"""Attach a note to a finding, keyed on its identity (as the ``ai`` task's add_note does)."""
		from secator.ai.tools.findings import _NOTE_IDENTITY_FIELDS, _note_stringify
		_type = doc['_type']
		return self.engine.create_note({
			'target_type': _type,
			'target_key': {name: _note_stringify(doc.get(name)) for name in _NOTE_IDENTITY_FIELDS[_type]},
			'body': body, 'changes': [], 'author_id': 'cli', 'author_email': '',
			'created_at': datetime.now(timezone.utc), 'edited_at': None,
			'_context': {'workspace_id': self.engine.workspace_id}})

	# ---------- runners ----------

	def search_runners(self, text=''):
		"""Runners (tasks, workflows, scans) matching search terms, most recent first.

		Raises:
			QuerySyntaxError: the search cannot be translated.
		"""
		query = search_to_query(text, 'runner')
		runners = self.engine.list_runners(workspace_id=self.engine.workspace_id, order='desc')
		return [r for r in runners if not query or match_query(r, query)]

	def can_delete(self, runner):
		"""Whether the runner can be deleted on its own: not a chunk (part of its task), and not a local
		child runner (it shares its root runner's report folder)."""
		if runner.get('chunk'):
			return False
		return self.driver != 'local' or str(runner.get('_id', '')).count('/') == 1

	def delete_runner(self, runner):
		"""Delete a runner and its findings, as ``secator report delete`` does.

		Returns:
			tuple: (whether every deletion succeeded, the messages it printed).
		"""
		from secator.cli import _delete_one_report
		from rich.text import Text
		from secator.rich import console
		rtype = (runner.get('config') or {}).get('type') or str(runner.get('_type', '')).removesuffix('s')
		if self.driver == 'local':
			plural, number = str(runner['_id']).split('/')
		else:
			plural, number = f'{rtype}s', runner_key(runner.get('context') or {}, rtype)
		with console.capture() as capture:
			ok = _delete_one_report(self.workspace_name, plural, rtype, number, number, self.driver)
		return ok, Text.from_ansi(capture.get()).plain.strip()
