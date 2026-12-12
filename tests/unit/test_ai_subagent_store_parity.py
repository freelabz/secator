"""The store reads and writes a parent and its subagent exchange messages with, on the json, sqlite, mongodb and api
drivers: the subagent reads its parent's pending messages of its session, marks one consumed; the parent marks the
unread ones at the subagent's end."""
import pytest

from tests.unit.test_query_driver_parity import WS, _Backends

mongomock = pytest.importorskip('mongomock')

CHILD = 'child-session'


def _steer(uuid, session=CHILD, status='pending', **extra):
	return {'_type': 'ai', '_uuid': uuid, 'ai_type': 'steer', 'status': status, 'content': f'text {uuid}',
	        'is_false_positive': False, '_tagged': True, '_context': {'workspace_id': WS, 'session_id': session},
	        'extra_data': extra}


DOCS = [
	_steer('p1', **{'from': 'parent'}),
	_steer('p2', **{'from': 'parent'}),
	_steer('done', status='consumed', **{'from': 'parent'}),
	_steer('user'),                                   # a steer that is not its parent's
	_steer('other', session='another', **{'from': 'parent'}),
]
PENDING = {'_type': 'ai', '_context.session_id': CHILD, 'ai_type': 'steer', 'status': 'pending',
           'extra_data.from': 'parent'}


class _Store(_Backends):
	"""The parity backends; the api one also applies the per-doc writes it sends."""

	def api(self):
		from bson import ObjectId
		backend = super().api()
		collection = mongomock.MongoClient().main.findings
		collection.insert_many([dict(d) for d in self.findings])

		def fake_request(method, endpoint, data=None):
			if method == 'PUT':
				collection.update_one({'_id': ObjectId(endpoint.rsplit('/', 1)[-1])}, {'$set': data})
				return {}
			docs = list(collection.find(data or {}))
			for d in docs:
				d['_id'] = str(d['_id'])
			return {'items': docs}

		backend._make_request = fake_request
		return backend


@pytest.fixture
def store():
	b = _Store(DOCS)
	yield b
	b.close()


@pytest.mark.parametrize('driver', ['json', 'sqlite', 'mongodb', 'api'])
def test_a_subagent_reads_and_consumes_its_parent_messages(store, driver):
	backend = getattr(store, driver)()
	assert sorted(d['_uuid'] for d in backend.search(dict(PENDING))) == ['p1', 'p2']
	backend.update({'_type': 'ai', '_context.session_id': CHILD, 'ai_type': 'steer', '_uuid': 'p1'},
	               {'$set': {'status': 'consumed', 'extra_data.consumed_at': 1.0}})
	[unread] = backend.search(dict(PENDING))
	assert unread['_uuid'] == 'p2'
	backend.update({'_type': 'ai', '_context.session_id': CHILD, 'ai_type': 'steer', '_uuid': 'p2'},
	               {'$set': {'status': 'unread'}})
	assert backend.search(dict(PENDING)) == []
	[consumed] = [d for d in backend.search({'_type': 'ai', '_uuid': 'p1'})]
	assert consumed['status'] == 'consumed' and consumed['extra_data']['from'] == 'parent'
