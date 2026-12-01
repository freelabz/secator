"""Behaviours of the tool pipeline that are pinned on their own: one class per behaviour."""
import itertools
from unittest import mock

import pytest

from secator.definitions import ADDONS_ENABLED

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')

if ADDONS_ENABLED['ai']:
	from secator.ai.agent import Agent, Run, State
	from secator.ai.encryption import SensitiveDataEncryptor
	from secator.ai.interactivity import Frontend
	from secator.ai.tools.base import ActionContext
	from secator.tasks.ai import ai as AiTask
	from tests.unit.test_ai_actions import _children, _run
	from tests.unit.test_ai_pipeline import Echo, Quiet, Unlock, context, register, run, tool_call  # noqa: F401

# What a call of a batch can come to, by name: (tool, arguments).
CALLS = {
	'rejected': ('no_such_tool', {}),
	'malformed': ('echo_test', '{"text": '),
	'items': ('echo_test', {'text': 'a'}),
	'no item': ('quiet_test', '{}'),
	'segment end': ('unlock_test', '{}'),
}
TOOLS = ('echo_test', 'quiet_test', 'unlock_test')
ORDERS = list(itertools.permutations(('rejected', 'items', 'no item'))) + [
	('items', 'segment end', 'no item', 'rejected', 'items'),
	('no item', 'malformed', 'segment end', 'items', 'rejected'),
]


def batch(order):
	return [tool_call(f'c{n}', *CALLS[kind]) for n, kind in enumerate(order)]


class TestResultsInCallOrder:

	@pytest.fixture(autouse=True)
	def tools(self, register):  # noqa: F811
		for tool in (Echo, Quiet, Unlock):
			register(tool)
		with mock.patch('secator.definitions.IN_WORKER', True):
			yield

	@pytest.mark.parametrize('order', ORDERS, ids=' > '.join)
	def test_outcome_results(self, order):
		_, outcome = run(batch(order), context(tools=set(TOOLS)))
		assert [result.call.id for result in outcome.results] == [f'c{n}' for n in range(len(order))]
		assert [result.index for result in outcome.results] == list(range(len(order)))

	@pytest.mark.parametrize('order', ORDERS, ids=' > '.join)
	def test_tool_messages_of_the_history(self, order):
		ctx = Run(targets=['example.com'], model='gpt-4o-mini', backend=Frontend(), results=[],
		          tools=set(TOOLS), emit=lambda item: None, relocate=lambda folder: None)
		ctx.backend.on_session(ctx)
		ctx.calls = batch(order)
		for _ in Agent(ctx).steps[State.TOOLS]():
			pass
		answered = [m['tool_call_id'] for m in ctx.history.messages if m['role'] == 'tool']
		assert answered == [f'c{n}' for n in range(len(order))]


PROMPT_KEYS = {'permission_type', 'value', 'choices', 'multiple', 'prompt_uuid'}


class TestOnePromptShape:

	@pytest.mark.parametrize('args, choices, multiple', [
		({'reason': 'All done.'}, [], False),
		({'reason': 'Which one?', 'choices': ['Scan it', 'Leave it']}, ['Scan it', 'Leave it'], False),
		({'reason': 'Which ones?', 'choices': ['a', 'b'], 'multiple': True}, ['a', 'b'], True),
	])
	def test_the_stop_item_carries_every_prompt_key(self, args, choices, multiple):
		items, outcome = run([tool_call('c1', 'stop', args)], context())
		[stopped] = items
		assert (stopped.ai_type, stopped.content, stopped.choices, stopped.multiple) == (
			'stopped', args['reason'], choices, multiple)
		assert set(stopped.extra_data) == PROMPT_KEYS
		assert {key: stopped.extra_data[key] for key in PROMPT_KEYS - {'prompt_uuid'}} == {
			'permission_type': '', 'value': '', 'choices': choices, 'multiple': multiple}
		assert stopped.extra_data['prompt_uuid'] and outcome.results == []

	def test_each_stop_has_its_own_id(self):
		ids = {run([tool_call('c1', 'stop', {'reason': 'done'})], context())[0][0].extra_data['prompt_uuid']
		       for _ in range(3)}
		assert len(ids) == 3
