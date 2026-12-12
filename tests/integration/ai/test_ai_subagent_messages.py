"""A parent agent messages its running subagent through the store of the run, on each store driver: the parent and
the subagent are separate runners that share only the store."""
import re

import pytest

from tests.integration.ai.conftest import driver_context, store_for
from tests.integration.ai.scripted import call, say, tools

PARENT_SAYS = 'Skip port 8080, look at /admin'


@pytest.fixture
def fast_store_poll(monkeypatch):
	from secator.ai.interactivity import Subagent
	monkeypatch.setattr(Subagent, 'poll_interval', 0.1)


def _message(request):
	"""The parent's second turn: a message to the subagent its first turn started (its id is in the job record)."""
	subagent_id = re.search(r'\bsa-[0-9a-f]{8}\b', request.text()).group(0)
	return tools(call('message_subagent', id='msg', subagent_id=subagent_id, text=PARENT_SAYS))


def _read(request):
	"""The subagent's second turn: the parent's message is in its conversation."""
	assert f'[Message from your parent agent]: {PARENT_SAYS}' in request.text()
	return say('Read it: done.')


def test_a_message_reaches_the_subagent_through_the_store(run_ai, model, driver, fast_store_poll):
	child = f'msg-{driver}-child'
	model.script([tools(call('run_shell', id='work', command='sleep 2; echo worked', description='Work')), _read],
	             tag=child)
	context = driver_context(driver, session_id=f'msg-{driver}')
	run = run_ai(f'msg-{driver}', [
		tools(call('run_subagent', id='sub', objective=f'[scenario:{child}] Check the lab home page.',
		           targets=['127.0.0.1'], description='Subagent')),
		_message,
		say('Waiting for the subagent.'),
		tools(call('check_background_jobs', id='chk')),
		say('done'),
	], context=context)
	assert model.remaining(child) == 0, 'the subagent never read the message'
	assert run.tool_result('msg').startswith('Delivered to sa-')
	steers = [d for d in store_for(context).search({'_type': 'ai', 'ai_type': 'steer'})
	          if (d.get('extra_data') or {}).get('from') == 'parent']
	assert [(d['content'], d['status']) for d in steers] == [(PARENT_SAYS, 'consumed')]
	assert steers[0]['_context']['session_id'] != context['session_id']   # the subagent's session
