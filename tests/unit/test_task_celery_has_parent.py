"""A task dispatched to a worker keeps its parent link.

`Task.build_celery_workflow` builds the worker-side `run_command` for the SAME
runner (same doc). A child task (started by another runner with
`has_parent=True`) must stay a child there, else the worker persists it as a
top-level run.
"""
import unittest

from secator.runners import Task
from secator.template import TemplateLoader


def _signature_opts(task):
	canvas = task.build_celery_workflow()
	sig = canvas.tasks[0]
	return sig.args[3]


class TestTaskCeleryHasParent(unittest.TestCase):

	def _task(self, **run_opts):
		tpl = TemplateLoader(input={'name': 'httpx', 'type': 'task'})
		return Task(tpl, ['example.com'], run_opts={'dry_run': True, 'sync': False, **run_opts}, context={})

	def test_child_task_keeps_has_parent(self):
		self.assertTrue(_signature_opts(self._task(has_parent=True))['has_parent'])

	def test_top_level_task_has_no_parent(self):
		self.assertFalse(_signature_opts(self._task())['has_parent'])
