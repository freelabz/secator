"""A subagent's permission request reaches its parent through the store, on each store driver: the parent and the
subagent are separate runners that share only the store. The parent's model asks for an allow; the parent's user
(a client answering its prompts in the store) approves it; the subagent's call then runs."""
import re

import pytest

from tests.integration.ai.conftest import Answerer, driver_context, store_for
from tests.integration.ai.scripted import call, say, tools

COMMAND = 'python3 -c "print(7 * 6)"'


@pytest.fixture
def fast_store_poll(monkeypatch, remote):
	from secator.ai.interactivity import Subagent
	monkeypatch.setattr(Subagent, 'poll_interval', 0.1)
	remote.set_timeout(8)   # the subagent waits as long for its parent's answer


def _shell(call_id, command):
	return tools(call('run_shell', id=call_id, command=command, description=f'Shell {call_id}'))


def _allow(request):
	"""The parent's model answers the request listed in its <background_jobs> block."""
	found = re.search(r'PERMISSION REQUEST (r-[0-9a-f]{8}) from (sa-[0-9a-f]{8})', request.text())
	assert found, 'no permission request in the status block'
	return tools(call('message_subagent', id='answer', subagent_id=found.group(2), request_id=found.group(1),
	                  decision='allow'))


def test_a_request_approved_by_the_parent_user(run_ai, model, driver, fast_store_poll):
	child = f'relay-{driver}-child'
	model.script([_shell('needs', COMMAND), say('Ran it.')], tag=child)
	context = driver_context(driver, session_id=f'relay-{driver}')
	relayed = []

	def answer(doc):
		if doc.get('ai_type') != 'permission':
			return None
		if 'Permission request from subagent' in (doc.get('content') or ''):
			relayed.append(doc)
		return 'allow'

	with Answerer(context, answer, types=('permission',)):
		run = run_ai(f'relay-{driver}', [
			tools(call('run_subagent', id='sub', objective=f'[scenario:{child}] Check the lab home page.',
			           targets=['127.0.0.1'], description='Subagent')),
			_shell('wait1', 'sleep 1; echo waited'),
			_allow,
			_shell('wait2', 'sleep 3; echo waited'),
			tools(call('check_background_jobs', id='chk')),
			tools(call('stop', id='stop', reason='done')),
		], context=context, interactive='remote')
	assert model.remaining(child) == 0
	assert run.tool_result('answer').startswith('Approved: sa-')
	assert [d['extra_data']['value'] for d in relayed] == [COMMAND]   # the parent's user was asked the stored value
	[request] = [d for d in store_for(context).search({'_type': 'ai', 'ai_type': 'permission'})
	             if (d.get('extra_data') or {}).get('to') == 'parent']
	assert (request['status'], request['answer']) == ('answered', 'allow')
	assert '42' in model.for_tag(child)[-1].text()   # the subagent's call ran: its output is in its last request
