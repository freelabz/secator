from secator.config import CONFIG
from secator.runners import Runner
from secator.loader import discover_tasks


class TaskNotFoundError(ValueError):
	"""Raised when a task class cannot be found by name."""
	pass


class Task(Runner):
	"""Task runner type. Carries task-level configuration + the task-class lookup; the Celery
	workflow is built by ``secator.runners._builders.build_task`` (dispatched from
	``Runner.build_celery_workflow`` by ``config.type``)."""

	default_exporters = CONFIG.tasks.exporters

	@staticmethod
	def get_task_class(name):
		"""Get task class from a name.

		Args:
			name (str): Task name.
		"""
		if '/' in name:
			name = name.split('/')[0]
		tasks_classes = discover_tasks()
		for task_cls in tasks_classes:
			if task_cls.__name__ == name:
				return task_cls
		raise TaskNotFoundError(f'Task {name} not found. Aborting.')
