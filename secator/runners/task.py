from secator.config import CONFIG
from secator.runners import Runner
from secator.runners._helpers import resolve_task_queue
from secator.loader import discover_tasks
from celery import chain


class TaskNotFoundError(ValueError):
	"""Raised when a task class cannot be found by name."""
	pass


class Task(Runner):

	default_exporters = CONFIG.tasks.exporters

	def build_celery_workflow(self):
		"""Build Celery workflow for task execution.

		Args:
			run_opts (dict): Run options.
			results (list): Prior results.

		Returns:
			celery.Signature: Celery task signature.
		"""
		from secator.celery import run_command

		# Get task class
		task_cls = Task.get_task_class(self.config.name)

		# Run opts
		opts = self.run_opts.copy()
		opts.pop('output', None)
		opts.pop('profiles', None)
		opts.pop('no_poll', False)

		# Set output types
		self.output_types = task_cls.output_types

		# Set hooks and reports
		self.enable_hooks = False   # Celery will handle hooks
		self.enable_reports = self.run_opts.get('enable_reports', True)  # Task will handle reports

		# Get hooks
		hooks = self._hooks.get(Task, {})
		opts['hooks'] = hooks
		opts['context'] = self.context.copy()
		opts['reports_folder'] = str(self.reports_folder)

		# Task class will handle those
		opts['enable_reports'] = False
		opts['enable_profiles'] = False
		opts['enable_duplicate_check'] = False
		opts['print_start'] = False
		opts['print_end'] = False
		opts['print_target'] = False
		# The worker-side task IS this runner (same doc), so it keeps this runner's parent link:
		# a task started by another runner stays a child when it runs in a worker.
		opts['has_parent'] = self.has_parent
		opts['skip_if_no_inputs'] = False
		opts['caller'] = 'Task'

		# Create task signature. The queue is the task's profile. A dynamic (callable) profile
		# encodes the task author's per-run resource routing (e.g. katana headless -> extra_large)
		# and always wins. Only a STATIC profile is overridable via `tasks.overrides.<task>.profile`
		# (e.g. route nmap to a long-running pool with SECATOR_TASKS_OVERRIDES_NMAP_PROFILE) — so an
		# env override can never silently flatten a dynamic profile and send a heavy variant to a
		# small pool. (The instance-level override in Command.__init__ runs on the worker, too late
		# to affect routing.)
		profile = resolve_task_queue(task_cls, opts)
		sig = run_command.si([], self.config.name, self.inputs, opts).set(queue=profile)
		task_id = sig.freeze().task_id
		self.add_subtask(task_id, self.config.name, self.description)
		return chain(sig)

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
