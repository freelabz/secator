"""Regression tests for the MongoDB driver hooks.

A runner whose state (or a single finding) exceeds MongoDB's 16MB BSON limit used
to raise `pymongo.errors.DocumentTooLarge` straight through `run_hooks`, crashing
the runner. The hooks must instead catch it, emit a Warning, and carry on.
"""
import unittest
from unittest.mock import MagicMock, patch

import pytest

# The mongodb addon (pymongo) is an optional extra and is NOT installed in the base
# unit-test environment (CI). Skip this whole module cleanly when it's absent —
# importing secator.hooks.mongodb also pulls pymongo, so guard before that import.
pymongo = pytest.importorskip("pymongo")

from secator.hooks import mongodb  # noqa: E402
from secator.output_types import Info, Warning, Vulnerability  # noqa: E402


class _Cfg:
    type = "task"
    name = "nmap"


class _FakeRunner:
    def __init__(self):
        self.config = _Cfg()
        self.context = {"task_id": "0" * 24}
        self.unique_name = "nmap"
        self.status = "RUNNING"
        self.results = []
        self.last_updated_db = None

    def toDict(self):
        return {"status": "RUNNING"}

    def add_result(self, item, **kwargs):
        self.results.append(item)


def _client_raising_too_large():
    """A mongo client mock whose writes all raise DocumentTooLarge."""
    client = MagicMock()
    coll = client.main.__getitem__.return_value
    err = pymongo.errors.DocumentTooLarge("'update' command document too large")
    coll.update_one.side_effect = err
    coll.insert_one.side_effect = err
    return client


class TestMongoDocumentTooLarge(unittest.TestCase):
    def test_update_runner_warns_instead_of_raising(self):
        with patch.object(mongodb, "get_mongodb_client", return_value=_client_raising_too_large()):
            runner = _FakeRunner()
            mongodb.update_runner(runner)  # must not raise
        warnings = [r for r in runner.results if isinstance(r, Warning)]
        self.assertEqual(len(warnings), 1)
        self.assertIn("16MB", warnings[0].message)

    def test_update_finding_warns_and_returns_item(self):
        with patch.object(mongodb, "get_mongodb_client", return_value=_client_raising_too_large()):
            runner = _FakeRunner()
            item = Info(message="x")
            out = mongodb.update_finding(runner, item)  # must not raise
        self.assertIs(out, item)  # item returned so the chain continues
        warnings = [r for r in runner.results if isinstance(r, Warning)]
        self.assertEqual(len(warnings), 1)
        self.assertIn("16MB", warnings[0].message)


class TestMongoTaggedDefault(unittest.TestCase):
    """#1315 + backlog fix: a real (dedupable) finding is stamped `_tagged: False` on
    insert so tag_duplicates index-seeks it, but an execution-metadata type
    (info/warning/error/stat) is stamped `_tagged: True` so it NEVER enters the untagged
    backlog (it's dropped by tag_duplicates anyway, and clogged 85% of prod's backlog)."""

    def _inserted_doc(self, item):
        from bson.objectid import ObjectId
        client = MagicMock()
        coll = client.main.__getitem__.return_value
        coll.insert_one.return_value = MagicMock(inserted_id=ObjectId())
        with patch.object(mongodb, "get_mongodb_client", return_value=client):
            mongodb.update_finding(_FakeRunner(), item)
        return coll.insert_one.call_args[0][0]

    def test_dedupable_finding_stamped_untagged(self):
        doc = self._inserted_doc(Vulnerability(name='CVE-2025-53020', id='CVE-2025-53020', matched_at='h:80'))
        self.assertIn("_tagged", doc)
        self.assertFalse(doc["_tagged"])

    def test_metadata_type_stamped_tagged(self):
        # `info` is in CONFIG.addons.mongodb.duplicate_exclude_types -> tagged True on insert.
        doc = self._inserted_doc(Info(message="x"))
        self.assertTrue(doc["_tagged"])

    def test_finding_uuid_is_native_id_on_insert(self):
        """The mongodb driver OWNS identity: the inserted doc's `_uuid` == str(_id),
        overriding any uuid4 runner-core pre-stamped, so get-by-uuid is an `_id`
        index-seek (not a per-workspace scan) and it matches `_related` (str(_id))."""
        import uuid as _uuid
        from bson.objectid import ObjectId
        v = Vulnerability(name='CVE-2025-53020', id='CVE-2025-53020', matched_at='h:80')
        prestamped = str(_uuid.uuid4())  # what runner-core add_result stamps for id-less backends
        v._uuid = prestamped
        doc = self._inserted_doc(v)
        self.assertIsInstance(doc["_id"], ObjectId)
        self.assertEqual(doc["_uuid"], str(doc["_id"]))
        self.assertNotEqual(doc["_uuid"], prestamped)  # the uuid4 was replaced by the native id


if __name__ == "__main__":
    unittest.main()


class TestTagDuplicatesBaselineProjection(unittest.TestCase):
    """The baseline (whole workspace) is read in one cursor projected to the dedup fields,
    and a projected pass tags the same duplicates."""

    def _run(self, docs_by_call):
        client = MagicMock()
        findings = client.main.findings
        cursors = []
        for docs in docs_by_call:
            cursor = MagicMock()
            cursor.sort.return_value = cursor
            cursor.limit.return_value = cursor
            cursor.__iter__.return_value = iter(docs)
            cursors.append(cursor)
        findings.find.side_effect = cursors
        with patch.object(mongodb, "get_mongodb_client", return_value=client):
            mongodb.tag_duplicates("ws1", exclude_types=["info"])
        return findings

    def test_baseline_read_in_one_projected_cursor(self):
        from bson.objectid import ObjectId
        base = Vulnerability(name="CVE-1", id="CVE-1", matched_at="h:80", description="d" * 100)
        new = Vulnerability(name="CVE-1", id="CVE-1", matched_at="h:80")
        base_doc = {**base.toDict(), "_id": ObjectId()}
        new_doc = {**new.toDict(), "_id": ObjectId()}
        projected = {k: v for k, v in base_doc.items() if k in mongodb.baseline_fields(
            mongodb.CONFIG.addons.mongodb.duplicate_main_copy_fields) or k == "_id"}
        findings = self._run([[projected], [new_doc]])

        (q1, proj1), (q2,) = [c.args for c in findings.find.call_args_list]
        self.assertNotIn("_type", q1)  # every type, one cursor
        self.assertTrue(q1["_tagged"])
        self.assertNotIn("description", proj1)
        self.assertNotIn("extra_data", proj1)
        self.assertEqual(q2["_tagged"], {"$in": [False, None]})
        # The projected baseline doc still matches: the new finding becomes the main one and
        # the baseline doc is tagged its duplicate.
        ops = findings.bulk_write.call_args.args[0]
        updates = {str(op._filter["_id"]): op._doc["$set"] for op in ops}
        self.assertFalse(updates[str(new_doc["_id"])]["_context.workspace_duplicate"])
        self.assertEqual(updates[str(new_doc["_id"])]["_related"], [str(base_doc["_id"])])
        self.assertTrue(updates[str(base_doc["_id"])]["_context.workspace_duplicate"])


class TestMongoBulkFindings(unittest.TestCase):
    """`update_findings` writes a batch in one bulk write, with the same identity rule as
    `update_finding`: a new finding gets a new ObjectId as `_uuid`, set once the write succeeds."""

    def test_one_bulk_write_and_native_ids(self):
        from bson.objectid import ObjectId
        client = MagicMock()
        coll = client.main.__getitem__.return_value
        stored = Info(message="stored")
        stored._uuid = str(ObjectId())
        new = Vulnerability(name='CVE-2025-53020', id='CVE-2025-53020', matched_at='h:80')
        with patch.object(mongodb, "get_mongodb_client", return_value=client):
            mongodb.update_findings(_FakeRunner(), [stored, new])
        self.assertEqual(coll.bulk_write.call_count, 1)
        ops = coll.bulk_write.call_args.args[0]
        self.assertIsInstance(ops[0], pymongo.UpdateOne)
        self.assertIsInstance(ops[1], pymongo.InsertOne)
        self.assertEqual(ops[1]._doc["_uuid"], str(ops[1]._doc["_id"]))
        self.assertEqual(new._uuid, str(ops[1]._doc["_id"]))
        self.assertFalse(ops[1]._doc["_tagged"])

    def test_too_large_falls_back_to_one_write_each(self):
        client = _client_raising_too_large()
        coll = client.main.__getitem__.return_value
        coll.bulk_write.side_effect = pymongo.errors.DocumentTooLarge("too large")
        runner = _FakeRunner()
        with patch.object(mongodb, "get_mongodb_client", return_value=client):
            mongodb.update_findings(runner, [Info(message="a"), Info(message="b")])
        self.assertEqual(coll.insert_one.call_count, 2)
        self.assertEqual(len([r for r in runner.results if isinstance(r, Warning)]), 2)

    def test_failed_writes_retried_alone_and_written_ids_kept(self):
        client = MagicMock()
        coll = client.main.__getitem__.return_value
        coll.bulk_write.side_effect = pymongo.errors.BulkWriteError(
            {"writeErrors": [{"index": 1, "code": 10334, "errmsg": "too large"}]})
        first, second = Info(message="a"), Info(message="b")
        with patch.object(mongodb, "get_mongodb_client", return_value=client):
            mongodb.update_findings(_FakeRunner(), [first, second])
        ops = coll.bulk_write.call_args.args[0]
        self.assertEqual(first._uuid, str(ops[0]._doc["_id"]))  # written by the bulk: its id is kept
        self.assertEqual(coll.insert_one.call_count, 1)  # the failed one, written on its own
        self.assertEqual(second._uuid, str(coll.insert_one.call_args[0][0]["_id"]))
