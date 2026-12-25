"""A host-taking task fed secator's fan-in join `<asset>~<tech/version>` is scoped on the asset, not rejected.

Regression: search_vulns (and searchsploit) receive `matched_at~product version` query strings. The guardrail
validated the whole composite as a host, so `https://secator.cloud~nginx 1.30.8` tripped the no-whitespace target
check and was denied "Invalid target". Only the asset before `~` is the target; the qualifier after it is
associated product data (it may contain spaces) and is not a host.
"""
import pytest

from secator.definitions import ADDONS_ENABLED

if not ADDONS_ENABLED['ai']:
	pytest.skip('ai addon not installed', allow_module_level=True)

from secator.ai.guardrails import PermissionEngine

RULES = {"allow": ["task(*)", "target({targets})"], "deny": [], "ask": ["target(*)"]}


def _engine():
	return PermissionEngine(RULES, targets=["secator.cloud"])


def _action(targets):
	return {"action": "task", "name": "search_vulns", "targets": targets}


def test_fanin_asset_is_not_an_invalid_target():
	found, _, invalid = _engine()._runner_values(_action(["https://secator.cloud~nginx 1.30.8"]))
	assert invalid == []                                   # the space in the qualifier no longer rejects it
	assert [str(t) for t in found] == ["https://secator.cloud"]  # scoped on the asset before `~`


def test_fanin_in_scope_asset_is_allowed():
	verdict = _engine().check_action(_action(["https://secator.cloud~nginx 1.30.8", "https://secator.cloud~fastapi 0.1.0"]))
	assert verdict.decision == "allow"


def test_fanin_out_of_scope_asset_is_still_caught_on_the_asset():
	verdict = _engine().check_action(_action(["https://evil.com~nginx 1.30.8"]))
	assert verdict.decision == "ask"
	assert [(p.ptype, p.value) for p in verdict.pending] == [("target", "https://evil.com")]


def test_malformed_target_without_join_still_rejected():
	_, _, invalid = _engine()._runner_values(_action(["foo bar baz"]))
	assert invalid and "Invalid target" in invalid[0].reason


if __name__ == '__main__':
	import unittest
	unittest.main()
