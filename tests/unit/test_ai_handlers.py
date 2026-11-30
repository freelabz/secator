# tests/unit/test_ai_handlers.py
"""Tests for AI action handlers and context."""

import unittest
from dataclasses import fields

from secator.definitions import ADDONS_ENABLED


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestActionContext(unittest.TestCase):
    """Tests for the ActionContext dataclass."""

    def test_action_context_has_required_fields(self):
        from secator.ai.actions import ActionContext

        field_names = [f.name for f in fields(ActionContext)]

        self.assertIn('targets', field_names)
        self.assertIn('model', field_names)
        self.assertIn('encryptor', field_names)
        self.assertIn('dry_run', field_names)
        self.assertIn('context', field_names)
        self.assertIn('scope', field_names)
        self.assertIn('results', field_names)

    def test_action_context_defaults(self):
        from secator.ai.actions import ActionContext

        ctx = ActionContext(targets=['target.com'], model='gpt-4')

        self.assertEqual(ctx.targets, ['target.com'])
        self.assertEqual(ctx.model, 'gpt-4')
        self.assertFalse(ctx.encryptor.enabled)
        self.assertFalse(ctx.dry_run)
        self.assertFalse(ctx.verbose)
        self.assertEqual(ctx.context, {})
        self.assertEqual(ctx.scope, 'workspace')
        self.assertIsNone(ctx.results)

    def test_action_context_with_all_params(self):
        from secator.ai.actions import ActionContext
        from secator.ai.encryption import SensitiveDataEncryptor

        encryptor = SensitiveDataEncryptor()
        ctx = ActionContext(
            targets=['a.com', 'b.com'],
            model='claude-3',
            encryptor=encryptor,
            dry_run=True,
            verbose=True,
            context={'workspace_id': 'ws123'},
            scope='current',
            results=[{'_type': 'url', 'url': 'http://a.com'}],
        )

        self.assertEqual(ctx.targets, ['a.com', 'b.com'])
        self.assertEqual(ctx.model, 'claude-3')
        self.assertIsNotNone(ctx.encryptor)
        self.assertTrue(ctx.dry_run)
        self.assertTrue(ctx.verbose)
        self.assertEqual(ctx.context['workspace_id'], 'ws123')
        self.assertEqual(ctx.scope, 'current')


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestDispatch(unittest.TestCase):
    """Tests for pipeline.dispatch: preflight and run of one call."""

    def _dispatch(self, name, args, **ctx_kwargs):
        from secator.ai.actions import ActionContext
        from secator.ai.tools.base import Call
        from secator.ai.tools.pipeline import dispatch

        ctx = ActionContext(targets=['target.com'], model='gpt-4', **ctx_kwargs)
        return list(dispatch(Call(name, args), ctx))

    def test_unknown_tool_is_answered_not_raised(self):
        import json
        import types
        from secator.ai.actions import ActionContext
        from secator.ai.tools.pipeline import execute

        tool_call = types.SimpleNamespace(
            id='call_1', function=types.SimpleNamespace(name='unknown_tool', arguments=json.dumps({'x': 1})))
        results = list(execute([tool_call], ActionContext(targets=['target.com'], model='gpt-4')))

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].ai_type, 'tool_result')
        self.assertEqual(results[0].content, "[unknown_tool] rejected: unknown tool 'unknown_tool'")
        self.assertIn("unknown tool 'unknown_tool'", results[0].message['content'])

    def test_dispatch_stop(self):
        results = self._dispatch('stop', {'reason': 'Test complete'})

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]._type, 'ai')
        self.assertIn('Test complete', results[0].content)
        # Default stop is single-select.
        self.assertFalse(results[0].multiple)

    def test_dispatch_stop_multiple(self):
        results = self._dispatch('stop', {'reason': 'Pick targets', 'choices': ['a', 'b', 'c'], 'multiple': True})
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].multiple)
        self.assertEqual(results[0].choices, ['a', 'b', 'c'])
        self.assertTrue(results[0].extra_data.get('multiple'))

    def test_dispatch_task_dry_run(self):
        results = self._dispatch('run_task', {'name': 'nmap', 'targets': ['192.168.1.1']}, dry_run=True)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]._type, 'info')
        self.assertIn('DRY RUN', results[0].message)
        self.assertIn('nmap', results[0].message)

    def test_dispatch_workflow_dry_run(self):
        results = self._dispatch('run_workflow', {'name': 'host_recon', 'targets': ['example.com']}, dry_run=True)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]._type, 'info')
        self.assertIn('DRY RUN', results[0].message)
        self.assertIn('host_recon', results[0].message)

    def test_dispatch_task_config_is_api_serializable(self):
        """An AI-dispatched task must hydrate its class metadata so the serialized
        config.description is a str/None and config.input_types a list — NOT the empty
        DotMap `{}` an un-hydrated {type,name} stub produces, which the `api` driver's
        runner schema rejects (description must be str, input_types a list)."""
        from unittest import mock
        from secator.runners import Task as RealTask

        captured = {}

        class NoRunTask(RealTask):
            # Capture the processed config at iteration time; don't execute the command.
            def __iter__(self):
                captured['config'] = self.toDict()['config']
                return iter(())

        with mock.patch('secator.ai.tools.runners.Task', NoRunTask):
            self._dispatch('run_task', {'name': 'httpx', 'targets': ['scanme.example.com']},
                           context={'workspace_id': 'ws'})

        self.assertIn('config', captured)
        config = captured['config']
        self.assertIsInstance(config['input_types'], list)
        self.assertNotIsInstance(config['input_types'], dict)
        self.assertTrue(config['description'] is None or isinstance(config['description'], str))
        self.assertNotIsInstance(config['description'], dict)

    def test_dispatch_shell_dry_run(self):
        results = self._dispatch('run_shell', {'command': 'curl http://example.com'}, dry_run=True)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]._type, 'info')
        self.assertIn('DRY RUN', results[0].message)
        self.assertIn('curl', results[0].message)

    def test_dispatch_query_basic(self):
        results = self._dispatch('query_workspace', {'query': {'_type': 'vulnerability'}, 'limit': 10})

        # Should return results (may be empty or contain findings)
        self.assertIsInstance(results, list)

    def test_handle_runs_a_builtin_tool_on_an_action_dict(self):
        from secator.ai.actions import ActionContext
        from secator.ai.tools import TOOLS_BY_ACTION

        ctx = ActionContext(targets=['target.com'], model='gpt-4', dry_run=True)
        action = {'action': 'shell', 'command': 'id', 'tool_call_id': 'call_1', 'tool_call_name': 'run_shell'}
        results = list(TOOLS_BY_ACTION['shell'].handle(action, ctx))

        self.assertEqual([r.message for r in results], ['[DRY RUN] Would run: id'])
        self.assertEqual(results[0]._context, {'tool_call_id': 'call_1', 'tool_call_name': 'run_shell'})

    def test_dispatch_stamps_the_call_on_its_items(self):
        from secator.ai.actions import ActionContext
        from secator.ai.tools.base import Call
        from secator.ai.tools.pipeline import dispatch

        ctx = ActionContext(targets=[], model='m', context={'workspace_id': 'ws', 'task_id': 'parent'},
                            session_id='sess')
        results = list(dispatch(Call('update_plan', {'items': [{'text': 'recon', 'status': 'in_progress'}]},
                                     id='call_7'), ctx))

        self.assertEqual([r.ai_type for r in results], ['plan'])
        self.assertEqual(results[0]._context, {
            'workspace_id': 'ws', 'session_id': 'sess', 'tool_call_id': 'call_7', 'tool_call_name': 'update_plan'})


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestAITask(unittest.TestCase):
    """Tests for the ai task class."""

    def test_ai_task_has_required_opts(self):
        from secator.tasks.ai import ai

        required_opts = ['prompt', 'mode', 'model', 'api_base', 'sensitive',
                         'max_iterations', 'temperature', 'dry_run']
        for opt in required_opts:
            self.assertIn(opt, ai.opts, f"Missing opt: {opt}")

    def test_ai_task_output_types(self):
        from secator.tasks.ai import ai
        from secator.output_types import Ai, Vulnerability

        # AI task uses FINDING_TYPES which includes Ai and Vulnerability
        self.assertIn(Ai, ai.output_types)
        self.assertIn(Vulnerability, ai.output_types)

    def test_ai_task_tags(self):
        from secator.tasks.ai import ai

        self.assertIn('ai', ai.tags)
        self.assertIn('pentest', ai.tags)


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestChangeModeHandler(unittest.TestCase):
    """change_mode: model-driven mode switch, with the pinned-chat guard."""

    def _run(self, args, ctx):
        from secator.ai.tools.base import Call
        from secator.ai.tools.pipeline import dispatch
        return list(dispatch(Call('change_mode', args, id='call_1'), ctx))

    def _ctx(self, mode, mode_is_auto):
        from secator.ai.actions import ActionContext
        return ActionContext(targets=[], model='m', mode=mode, mode_is_auto=mode_is_auto)

    def test_auto_escalation_signals_mode_changed(self):
        from secator.output_types import Ai
        out = self._run({'mode': 'scan'}, self._ctx('chat', True))
        self.assertEqual(len(out), 1)
        self.assertIsInstance(out[0], Ai)
        self.assertEqual(out[0].ai_type, 'mode_changed')
        self.assertEqual(out[0].content, 'scan')
        self.assertEqual(out[0]._context, {'tool_call_id': 'call_1', 'tool_call_name': 'change_mode'})

    def test_legacy_attack_target_aliases_to_scan(self):
        out = self._run({'mode': 'attack'}, self._ctx('chat', True))
        self.assertEqual(out[0].content, 'scan')

    def test_pinned_chat_cannot_self_escape(self):
        from secator.output_types import Ai, Error
        out = self._run({'mode': 'scan'}, self._ctx('chat', False))
        self.assertTrue(out and isinstance(out[0], Error))
        self.assertIn('pinned to read-only chat', out[0].message)
        self.assertEqual(out[0]._context['tool_call_id'], 'call_1')
        self.assertFalse(any(isinstance(o, Ai) and o.ai_type == 'mode_changed' for o in out))

    def test_pinned_action_mode_can_switch(self):
        from secator.output_types import Ai
        out = self._run({'mode': 'exploit'}, self._ctx('scan', False))
        self.assertTrue(any(isinstance(o, Ai) and o.ai_type == 'mode_changed' and o.content == 'exploit'
                            for o in out))

    def test_invalid_target_rejected(self):
        from secator.output_types import Error
        for bad in ('chat', '', 'nonsense'):
            out = self._run({'mode': bad}, self._ctx('chat', True))
            self.assertTrue(out and isinstance(out[0], Error), bad)

    def test_cannot_de_escalate(self):
        # change_mode only escalates: exploit -> scan (downgrade) is rejected with an
        # Error and never signals mode_changed.
        from secator.output_types import Ai, Error
        out = self._run({'mode': 'scan'}, self._ctx('exploit', True))
        self.assertTrue(out and isinstance(out[0], Error))
        self.assertFalse(any(isinstance(o, Ai) and o.ai_type == 'mode_changed' for o in out))

    def test_same_mode_is_benign_noop(self):
        # Re-requesting the current mode (the model was unsure which mode it was in) is a
        # no-op: a calm Info, NOT a scary "cannot de-escalate" Error, and no mode_changed.
        from secator.output_types import Ai, Error, Info
        out = self._run({'mode': 'scan'}, self._ctx('scan', True))
        self.assertTrue(out and isinstance(out[0], Info))
        self.assertFalse(any(isinstance(o, Error) for o in out))
        self.assertFalse(any(isinstance(o, Ai) and o.ai_type == 'mode_changed' for o in out))


@unittest.skipUnless(ADDONS_ENABLED['ai'], 'ai addon not installed')
class TestUpdatePlanHandler(unittest.TestCase):
    """update_plan: the whole list replaces the plan; a bad list is an Error the model reads."""

    def _run(self, args):
        from secator.ai.actions import ActionContext
        from secator.ai.tools.base import Call
        from secator.ai.tools.pipeline import dispatch
        return list(dispatch(Call('update_plan', args, id='call_1'), ActionContext(targets=[], model='m')))

    def test_plan_item_counts_and_names_the_current_step(self):
        out = self._run({'items': [
            {'text': 'recon', 'status': 'done'}, {'text': ' enumerate ', 'status': 'IN_PROGRESS'},
            'exploit', {'text': 'report', 'status': 'bogus'}, {'text': ''}, 42]})
        self.assertEqual([o.ai_type for o in out], ['plan'])
        self.assertEqual(out[0].content, 'enumerate')
        self.assertEqual(out[0].extra_data, {'done': 1, 'total': 4, 'items': [
            {'text': 'recon', 'status': 'done'}, {'text': 'enumerate', 'status': 'in_progress'},
            {'text': 'exploit', 'status': 'pending'}, {'text': 'report', 'status': 'pending'}]})
        self.assertEqual(out[0]._context, {'tool_call_id': 'call_1', 'tool_call_name': 'update_plan'})

    def test_no_step_in_progress_shows_the_count(self):
        out = self._run({'items': [{'text': 'a', 'status': 'done'}, {'text': 'b', 'status': 'skipped'}, {'text': 'c'}]})
        self.assertEqual(out[0].content, '2/3 steps done')

    def test_missing_or_empty_items_is_an_error(self):
        from secator.output_types import Error
        for args in ({}, {'items': []}, {'items': 'recon'}):
            out = self._run(args)
            self.assertEqual(len(out), 1, args)
            self.assertIsInstance(out[0], Error)
            self.assertEqual(out[0].message, 'update_plan requires a non-empty `items` list of {text, status}.')
        out = self._run({'items': [{'text': '  '}, {}]})
        self.assertIsInstance(out[0], Error)
        self.assertEqual(out[0].message, 'update_plan: no valid items (each needs a non-empty `text`).')


if __name__ == '__main__':
    unittest.main()
