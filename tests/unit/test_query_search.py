"""Search terms (`secator.query.search`): translation, errors, backwards compatibility with the
expression form, and identical results on the json, sqlite, mongodb and api drivers."""
import time

import pytest

from secator.query.search import QuerySyntaxError, is_expression, search_to_query
from secator.query.utils import python_expr_to_mongo

mongomock = pytest.importorskip('mongomock')

from tests.unit.test_query_driver_parity import DRIVERS, WS, _Backends  # noqa: E402

NOW = time.time()


def _f(uuid, _type, **fields):
	return {
		'_type': _type, '_uuid': uuid, 'is_false_positive': False, '_tagged': True,
		'_context': {'workspace_id': WS}, '_timestamp': NOW - 3600, **fields,
	}


FINDINGS = [
	_f('v1', 'vulnerability', name='Apache Log4j2 RCE', id='CVE-2021-44228', matched_at='https://api.example.com/',
		severity='critical', cvss_score=10.0, tags=['exploitable'], _source='nuclei'),
	_f('v2', 'vulnerability', name='nginx off-by-one', id='CVE-2021-23017', matched_at='https://www.example.com/',
		severity='high', cvss_score=7.5, tags=[]),
	_f('v3', 'vulnerability', name='Server banner', id='', matched_at='http://dev.example.org/',
		severity='info', cvss_score=0.0, _timestamp=NOW - 30 * 86400),
	_f('p1', 'port', host='api.example.com', ip='10.0.0.1', port=443, service_name='https'),
	_f('p2', 'port', host='mail.example.com', ip='10.0.0.2', port=25, service_name='smtp'),
	_f('p3', 'port', host='api.example.com', ip='10.0.0.1', port=8443, service_name='https-alt'),
	_f('e1', 'exploit', name='log4shell poc', id='EDB-1', provider='edb', cves=['CVE-2021-44228']),
	_f('e2', 'exploit', name='other poc', id='EDB-2', provider='edb', cves=[]),
	_f('t1', 'tag', name='secret', value='Apache-token', match='https://api.example.com/x'),
	_f('a1', 'user_account', username='jdoe', email='apache@example.com', site_name='GitHub'),
]


@pytest.fixture
def backends():
	b = _Backends(FINDINGS)
	yield b
	b.close()


def _uuids(backend, q, _type=None):
	query = search_to_query(q, _type)
	if _type:
		query = {'$and': [{'_type': _type}, query]} if query else {'_type': _type}
	return sorted(r['_uuid'] for r in backend.search(query))


@pytest.mark.parametrize('driver', DRIVERS)
@pytest.mark.parametrize('q, _type, expected', [
	# Bare text: case-insensitive, anchored at the start of a shown field.
	('apache', 'vulnerability', ['v1']),
	('APACHE', None, ['v1']),
	('example', 'vulnerability', []),
	('https://api', None, ['t1', 'v1']),
	('cve-2021', 'exploit', ['e1']),  # list field (cves), element-wise on every driver
	# PII fields are never searched by bare text (tag value, account email).
	('apache', 'tag', []),
	('apache', 'user_account', []),
	('-apache', 'vulnerability', ['v2', 'v3']),
	('"nginx off"', None, ['v2']),
	# Qualifiers.
	('severity:critical,high', 'vulnerability', ['v1', 'v2']),
	('sev:CRIT', 'vulnerability', ['v1']),
	('-severity:info', 'vulnerability', ['v1', 'v2']),
	('-severity:info', None, ['v1', 'v2']),  # like !~=: findings without a severity are dropped too
	('host:**', 'port', ['p1', 'p2', 'p3']),
	('cvss:>=7.5', 'vulnerability', ['v1', 'v2']),
	('-cvss_score:>7', 'vulnerability', ['v3']),
	('port:443,8443', 'port', ['p1', 'p3']),
	('port:>1000', 'port', ['p3']),
	('-port:443', 'port', ['p2', 'p3']),
	('host:*.example.com', 'port', ['p1', 'p2', 'p3']),
	('service:https*', 'port', ['p1', 'p3']),
	('host:api ip:10.0.0.1 -service_name:https-alt', 'port', ['p1']),
	('has:cves', 'exploit', ['e1']),
	('-has:cves', 'exploit', ['e2']),
	('cve:CVE-2021-44228', None, ['e1', 'v1']),
	('type:port,exploit name:log4', None, ['e1']),
	('-type:vulnerability,port,tag,user_account', None, ['e1', 'e2']),
	('after:7d', 'vulnerability', ['v1', 'v2']),
	('before:7d', 'vulnerability', ['v3']),
	('tag:exploit', 'vulnerability', ['v1']),
	('source:nuc', None, ['v1']),
	# Expressions keep working through the same entry point.
	('vulnerability.cvss_score > 7', None, ['v1', 'v2']),
	('port.port in [25, 443]', None, ['p1', 'p2']),
	('exploit', None, ['e1', 'e2']),
])
def test_search_parity(backends, driver, q, _type, expected):
	assert _uuids(getattr(backends, driver)(), q, _type) == expected


@pytest.mark.parametrize('q, message', [
	('sevrity:high', 'Did you mean "severity"?'),
	('severity:', 'Missing value after "severity:"'),
	('port:abc', '"port" is a number'),
	('name:>3', 'only numbers and dates'),
	('name:"apache', 'Unterminated quote'),
	('type:vulnerabilty', 'Did you mean "vulnerability"?'),
	('after:yesterday', 'needs a date'),
	('verified:maybe', 'true or false'),
	('after:99999999999d', 'out of range'),
	('name:a*b*c*d*e', 'At most 3'),
	('type:,', 'Missing value after "type:"'),
	('before:100000y', 'out of range'),
])
def test_errors(q, message):
	_type = 'port' if q.startswith('port') else 'vulnerability' if 'type:' not in q else None
	with pytest.raises(QuerySyntaxError, match=message):
		search_to_query(q, _type)


def test_text_that_looks_like_a_field_is_text():
	# A URL or host:port is not an unknown field.
	assert search_to_query('https://a.example.com', 'url') == {'$or': [
		{f: {'$regex': '(?i)^https://a\\.example\\.com'}} for f in ('url', 'host', 'title')]}
	assert 'host' in str(search_to_query('example.com:8080', 'port'))


def test_regex_is_escaped_and_anchored():
	q = search_to_query('name:a.b(c)*', 'vulnerability')
	assert q == {'name': {'$regex': '(?i)^a\\.b\\(c\\)'}}
	assert search_to_query('host:*.x.io', 'port') == {'host': {'$regex': '(?i)^.*\\.x\\.io'}}


def test_runner_scope():
	assert search_to_query('nmap', 'scan') == {'$or': [
		{'name': {'$regex': '(?i)^nmap'}}, {'targets': {'$regex': '(?i)^nmap'}}]}
	assert search_to_query('status:failure', 'runner') == {'status': {'$regex': '(?i)^failure'}}
	assert 'start_time' in search_to_query('after:2026-11-01', 'task')
	with pytest.raises(QuerySyntaxError):
		search_to_query('severity:high', 'workflow')


def test_record_type_field():
	# On DNS records `type:` is the record's own field; elsewhere it is the finding type.
	assert search_to_query('type:MX', 'record') == {'type': {'$regex': '(?i)^MX'}}
	assert search_to_query('type:record', None) == {'_type': 'record'}


@pytest.mark.parametrize('q', [
	'vulnerability.cvss_score > 7',
	'url.url ~= admin && url.status_code == 200',
	'severity != info || port.port in [80, 443]',
	'subdomain.verified',
	'not subdomain.verified',
	'{"_type": "url"}',
	'url',
	'vulnerability.severity in ["high", "critical"]',
	'url or vulnerability',
	'subdomain.verified and not url.alive',
])
def test_expressions_unchanged(q):
	assert is_expression(q) or q == 'url'
	assert search_to_query(q) == python_expr_to_mongo(q)


def test_search_terms_are_not_expressions():
	for q in ('cvss:>=7', 'port:<1024 host:api', 'nginx', '-severity:info', '"a == b"', 'name:a>b',
			'apache and nginx', 'cats or dogs'):
		assert not is_expression(q), q


def test_empty():
	assert search_to_query('') == {}
	assert search_to_query('   ', 'url') == {}


def test_types_without_text_fields():
	assert search_to_query('name:x', 'target') == {'name': {'$regex': '(?i)^x'}}
	with pytest.raises(QuerySyntaxError, match='use field:value'):
		search_to_query('hello', 'ai')
	with pytest.raises(QuerySyntaxError, match='Unknown type'):
		search_to_query('x', 'nope')


def test_wildcards_do_not_backtrack():
	start = time.time()
	query = search_to_query('host:a*a*a*' + 'a' * 40 + 'b', 'port')
	assert query['host']['$regex'].count('.*') == 3
	import re
	re.search(query['host']['$regex'], 'a' * 60)
	assert time.time() - start < 1


@pytest.mark.parametrize('driver', ['json', 'sqlite'])
def test_regex_on_object_field_matches_its_text(driver):
	# Element-wise matching is for lists only: on the json and sqlite drivers an object field
	# is still matched as its text, as before (mongodb never matches a regex on an object).
	docs = [_f('u1', 'url', url='https://a.example.com', response_headers={'Server': 'nginx'})]
	b = _Backends(docs)
	try:
		backend = getattr(b, driver)()
		assert [r['_uuid'] for r in backend.search({'response_headers': {'$regex': 'Server'}})] == ['u1']
	finally:
		b.close()
