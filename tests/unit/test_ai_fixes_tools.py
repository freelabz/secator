"""Tool results the model reads: a failing tool, a subagent's handback, a reply with odd tool-call ids."""
import json
from types import SimpleNamespace

import pytest

from secator.definitions import ADDONS_ENABLED

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')

if ADDONS_ENABLED['ai']:
	from secator.ai import llm
	from secator.ai.tools.base import ActionContext, BaseTool, Call
	from secator.ai.tools.pipeline import dispatch
	from secator.ai.interactivity import ParentChannel
	from secator.ai.tools.subagent import _handback
	from secator.output_types import Ai, Error, Warning


class Crashing(BaseTool):
	name = 'crashing_test'

	def run(self, call, ctx):
		raise RuntimeError('boom')
		yield


def test_failing_tool_says_where_it_failed_once():
	[error] = dispatch(Call('crashing_test', id='c1'), ActionContext(targets=[], model='m'), tool=Crashing())
	assert isinstance(error, Error)
	assert error.message == 'Action failed with error: RuntimeError: boom\nFix the issue and try again.'
	assert error.traceback.count('RuntimeError: boom') == 1 and len(error.traceback.splitlines()) <= 6


def child_item(ai_type, content='', tokens=0, **extra):
	context = {'ai_tokens': tokens, 'ai_prompt_tokens': tokens, 'ai_completion_tokens': 0, 'ai_cached_tokens': tokens // 2,
	           'ai_cache_write_tokens': 0, 'ai_cost': tokens / 100}
	return Ai(content=content, ai_type=ai_type, extra_data=extra, _context=context)


def test_handback_usage_is_what_the_subagent_spent_in_all():
	"""A summary of its history, a reply without text: calls that leave no `response` item are counted too."""
	items = [
		child_item('response', 'working', tokens=10),
		child_item('chat_compacted', 'Chat history compacted', tokens=25),
		child_item('response', 'done', tokens=40),
		Warning(message='LLM returned an empty response', _context=child_item('', tokens=55)._context),
	]
	[handback] = _handback(iter(items), 'sub-1', {}, ParentChannel())
	assert handback.extra_data['usage'] == {
		'tokens': 55, 'prompt_tokens': 55, 'completion_tokens': 0, 'cached_tokens': 27, 'cache_write_tokens': 0,
		'cost': 0.55}
	assert handback.content.startswith('done')


def test_handback_of_a_subagent_that_yielded_nothing_spent_nothing():
	[handback] = _handback(iter([]), 'sub-1', {}, ParentChannel())
	assert handback.extra_data['usage'] == {
		'tokens': 0, 'prompt_tokens': 0, 'completion_tokens': 0, 'cached_tokens': 0, 'cache_write_tokens': 0, 'cost': 0.0}


def _tool_call(call_id, **args):
	return SimpleNamespace(id=call_id, function=SimpleNamespace(name='run_shell', arguments=json.dumps(args)))


def _choice(*calls):
	return SimpleNamespace(message=SimpleNamespace(content=None, tool_calls=list(calls)), finish_reason='tool_calls')


def test_two_different_calls_under_one_id_are_both_kept():
	first, second = _tool_call('dup', command='id'), _tool_call('dup', command='whoami')
	third = _tool_call('', command='ls')
	_, calls, _ = llm._merge_choices([_choice(first, second, third)])
	assert [json.loads(c.function.arguments)['command'] for c in calls] == ['id', 'whoami', 'ls']
	assert len({c.id for c in calls}) == 3 and calls[0].id == 'dup'


def test_call_repeated_by_another_choice_is_kept_once():
	_, calls, _ = llm._merge_choices([_choice(_tool_call('c1', command='id')), _choice(_tool_call('c1', command='id'))])
	assert [c.id for c in calls] == ['c1']


def test_text_tool_calls_of_two_replies_never_share_an_id():
	text = '<tool_call>{"name": "run_shell", "arguments": {"command": "id"}}</tool_call>'
	(first,), _ = llm.parse_text_tool_calls(text)
	(second,), _ = llm.parse_text_tool_calls(text)
	assert first.id != second.id and first.id.startswith('textcall_') and first.id.endswith('_0_run_shell')
