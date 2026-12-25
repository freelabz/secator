"""A subagent waiting on a permission wakes a parked parent, exactly once, not only when a job ends.

Regression: a pending subagent permission request was not a wake source. After spawning background subagents the
parent parks at its end-of-turn wait, which only woke on a job ending or a message arriving. A subagent blocked on
an unmatched command (e.g. getent) therefore waited until some other subagent happened to finish before its
request was answered — and deadlocked if every subagent blocked before any produced output.
"""
import pytest

from secator.definitions import ADDONS_ENABLED

if not ADDONS_ENABLED['ai']:
	pytest.skip('ai addon not installed', allow_module_level=True)

from types import SimpleNamespace

from secator.ai.interactivity import Answer, ParentChannel, Prompt
from secator.ai.tools.subagent import SubagentHandle, awaiting_decision, requests_block, subagent_requests

SA = 'sa-1a2b3c4d'


def _ctx_with_request():
	channel = ParentChannel()
	handle = SubagentHandle(id=SA, session='child', mode='scan', channel=channel)
	prompt = Prompt('permission', 'No rule for command(s): getent', ['allow', 'deny'],
	                ptype='shell', value='getent hosts example.com', command='getent hosts example.com')
	request = channel.request(prompt)
	return SimpleNamespace(subagents={handle.id: handle}), request


def test_pending_request_wakes_the_parent():
	ctx, request = _ctx_with_request()
	assert subagent_requests(ctx) == [(SA, request)]
	assert awaiting_decision(ctx) is True   # a parked parent must take a turn to answer it


def test_offered_request_does_not_wake_again():
	ctx, request = _ctx_with_request()
	block = requests_block(ctx)
	assert 'PERMISSION REQUEST' in block and 'message_subagent' in block
	assert request.offered is True
	assert awaiting_decision(ctx) is False   # it reached the model: no re-wake on every poll


def test_answered_request_stops_waking():
	ctx, request = _ctx_with_request()
	request.resolve(Answer('allow'))   # the parent answered it
	assert subagent_requests(ctx) == []
	assert awaiting_decision(ctx) is False


if __name__ == '__main__':
	import unittest
	unittest.main()
