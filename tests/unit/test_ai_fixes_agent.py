"""Behaviours of the agent that are pinned one class each, apart from its transition tests."""
import pytest

from secator.ai import agent as agent_module
from secator.ai.agent import Budget, State
from secator.ai.history import STEER_PREFIX, SUMMARY_PREFIX
from secator.ai.commands import Action
from secator.ai.interactivity import Answer, Steer, approve
from secator.ai.llm import Reply
from secator.ai.session import Session
from secator.ai.tools.pipeline import Outcome
from secator.definitions import ADDONS_ENABLED
from secator.output_types import Ai
from tests.unit import test_ai_agent
from tests.unit.test_ai_agent import (
	MODEL, USAGE, Agent, Script, batch, make_run, notices, result, started, step, stored)

pytestmark = pytest.mark.skipif(not ADDONS_ENABLED['ai'], reason='ai addon not installed')
llm, pauses = test_ai_agent.llm, test_ai_agent.pauses   # the scripted model, and no real sleep


def responses(items):
	return [i for i in items if isinstance(i, Ai) and i.ai_type == 'response']


class TestDeclinedCall:
	"""A declined model call is an item like any reply; a reply of the fallback names the fallback."""

	def declined(self, tmp_path, llm, replies, **fields):
		run = make_run(tmp_path, announced=True, budget=Budget(9, used=2), **fields)
		agent = started(run)
		run.history.add_user('do it')
		llm.replies = list(replies)
		return [step(agent, State.MODEL)[0] for _ in replies], run

	@pytest.mark.parametrize('fallback', ['', 'other'])
	def test_declined_call_is_a_response_item_with_its_own_usage(self, tmp_path, llm, fallback):
		refusal = Reply(stop='refusal', model=MODEL, error='declined', category='safety', usage=USAGE)
		[items], run = self.declined(tmp_path, llm, [refusal], fallback_model=fallback)
		[item] = responses(items)
		assert items[0] is item   # before the warning that says what happens next
		assert (item.content, item.model, item.mode) == (f"'{MODEL}' declined this turn (safety).", MODEL, 'chat')
		assert item.extra_data == {'iteration': 2, 'max_iterations': 9, **USAGE}
		assert not item.message and not item.summary
		assert [m['role'] for m in run.history.messages] == ['system', 'user']   # a declined call is no turn

	def test_refusal_without_a_category(self, tmp_path, llm):
		[items], _ = self.declined(tmp_path, llm, [Reply(stop='refusal', model=MODEL, error='declined')])
		assert responses(items)[0].content == f"'{MODEL}' declined this turn (refusal)."

	def test_reply_of_the_fallback_names_the_fallback(self, tmp_path, llm):
		refusal = Reply(stop='refusal', model=MODEL, error='declined', category='safety', usage=USAGE)
		answer = Reply(content='fine', model='other', usage={**USAGE, 'tokens': 99})
		[first, second], run = self.declined(tmp_path, llm, [refusal, answer], fallback_model='other')
		assert [(i.model, i.extra_data['tokens']) for i in responses(first + second)] == [(MODEL, 10), ('other', 99)]
		assert run.context['ai_tokens'] == 109 and run.context['ai_cost'] == 1.0

	def test_fallback_that_declines_too_is_its_own_item(self, tmp_path, llm):
		replies = [Reply(stop='refusal', model=model, error='declined', usage=USAGE) for model in (MODEL, 'other')]
		[first, second], _ = self.declined(tmp_path, llm, replies, fallback_model='other')
		assert [i.model for i in responses(first + second)] == [MODEL, 'other']


class TestIterationCapItem:

	def test_spent_budget_says_so(self, tmp_path):
		run = make_run(tmp_path, budget=Budget(3, used=3), announced=True)
		items, state = step(started(run), State.PREPARE)
		assert state is State.SETTLE
		[(kind, message)] = notices(items)
		assert kind == 'Info' and message.startswith('Reached max iterations (3/3)')


class TestCompletedTurnItem:

	def test_completed_delivery_says_so(self, tmp_path, monkeypatch):
		monkeypatch.setattr('secator.ai.interactivity.load', lambda *args, **kwargs: Session(completed=True))
		run = make_run(tmp_path, Script(persistent=True), prompt='again')
		items, state = step(Agent(run), State.START)
		assert (state, notices(items)) == (State.DONE, [('Info', 'This turn already ran to its end: nothing to do.')])


class TestApprovalsSurviveRespawn:

	def test_stored_approvals_are_rules_of_the_engine_again(self, tmp_path, monkeypatch):
		approvals = [('shell', 'nmap -sV example.org', 'allow'), ('target', 'sub.example.org', 'allow_all')]
		monkeypatch.setattr('secator.ai.interactivity.load', lambda *args, **kwargs: stored('first', approvals=approvals))
		run = make_run(tmp_path, Script(persistent=True))
		assert list(run.permission_engine.runtime_allow) == []
		step(Agent(run), State.START)
		expected = make_run(tmp_path).permission_engine
		approve(expected, 'shell', 'nmap -sV example.org')
		approve(expected, 'target', 'sub.example.org', broad=True)
		engine = run.permission_engine
		assert list(engine.runtime_allow) == list(expected.runtime_allow) and list(engine.runtime_allow)
		assert engine.approved_shell_commands == {'nmap -sV example.org'}


class TestSteerStamp:
	"""The front end is told which message of the conversation a steer became."""

	def consumed(self, run, frontend, steers, prefix=STEER_PREFIX):
		messages = [m for m in run.history.messages if m['role'] == 'user'][-len(steers):]
		assert [m['content'] for m in messages] == [prefix + steer.text for steer in steers]
		assert len(frontend.consumed) == len(steers)
		for (steer, message), expected, sent in zip(frontend.consumed, messages, steers):
			assert steer is sent and message is expected

	def test_in_prepare(self, tmp_path):
		steers = [Steer('look at the login form', 'u1'), Steer('quickly', 'u2')]
		frontend = Script(steers=steers)
		run = make_run(tmp_path, frontend, announced=True)
		step(started(run), State.PREPARE)
		self.consumed(run, frontend, steers)

	def test_after_an_interjection_in_tools(self, tmp_path, monkeypatch):
		steers = (Steer('stop that', 'u1'),)
		frontend = Script()
		run = make_run(tmp_path, frontend, mode='scan', announced=True)
		outcome = Outcome(kind='interjected', results=[result(content='{"error": "not run"}')], steers=steers)
		monkeypatch.setattr(agent_module, 'execute', batch(outcome))
		step(started(run), State.TOOLS)
		self.consumed(run, frontend, steers)

	def test_for_a_message_received_in_wait(self, tmp_path):
		steers = (Steer('new idea', 'u1'),)
		frontend = Script(answers=[Answer('', action=Action.STEERS, steers=steers)], interactive=True)
		run = make_run(tmp_path, frontend, announced=True)
		step(started(run), State.WAIT)
		self.consumed(run, frontend, steers, prefix='')


class TestCompactionEntry:

	def compacted(self, tmp_path, llm, turns):
		run = make_run(tmp_path, announced=True, compact=True)
		agent = started(run)
		for n in range(turns):
			run.history.add_user(f'question {n}')
			run.history.add_assistant(f'answer {n}')
		llm.replies = [Reply(content='what happened so far', usage=USAGE)]
		items, _ = step(agent, State.PREPARE)
		return [i for i in items if isinstance(i, Ai) and i.ai_type == 'chat_compacted'], run

	def test_summary_is_the_message_of_the_entry_with_what_was_kept(self, tmp_path, llm):
		[item], run = self.compacted(tmp_path, llm, turns=4)
		summary = {'role': 'user', 'content': f'{SUMMARY_PREFIX}\n\nwhat happened so far'}
		assert {key: item.message[key] for key in ('role', 'content')} == summary
		# The last four messages are left as they are: two of them are replies of the model.
		assert item.extra_data == {'kept_from': 2}
		assert [m['content'] for m in run.history.messages[1:]] == [
			'question 0', summary['content'], 'question 2', 'answer 2', 'question 3', 'answer 3']
		assert item.content.startswith('Chat history compacted: ') and item.content.endswith(' estimated tokens')

	def test_no_entry_when_there_is_nothing_to_summarise(self, tmp_path, llm):
		items, _ = self.compacted(tmp_path, llm, turns=0)
		assert items == [] and llm.calls == []
