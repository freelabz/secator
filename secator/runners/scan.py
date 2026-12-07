import logging
from dotmap import DotMap

from secator.config import CONFIG
from secator.output_types import Info, Warning
from secator.runners._base import Runner
from secator.runners._helpers import disabled_message, is_disabled
from secator.runners.workflow import Workflow
from secator.safe_eval import safe_eval_condition
from secator.utils import merge_opts


logger = logging.getLogger(__name__)


class Scan(Runner):

	default_exporters = CONFIG.scans.exporters

	def build_celery_workflow(self):
		"""Build Celery workflow for scan execution.

		Returns:
			celery.Signature: Celery task signature.
		"""
		from celery import chain
		from secator.celery import mark_runner_started, mark_runner_completed
		from secator.template import TemplateLoader

		# A scan-level `description` belongs to the SCAN, not its workflows/tasks. Drop it
		# from a COPY of the scan options (never mutate self.config.options) so merge_opts
		# below can't cascade it; a `description` set explicitly on a workflow is kept.
		scan_opts = {k: v for k, v in self.config.options.items() if k != 'description'}

		# Set hooks and reports
		self.enable_hooks = False   # Celery will handle hooks
		self.enable_reports = True  # Workflow will handle reports
		self.print_item = not self.sync

		# Build chain of workflows
		sigs = []
		for name, workflow_opts in self.config.workflows.items():
			run_opts = self.run_opts.copy()
			run_opts.pop('profiles', None)
			# A scan-level `description` belongs to the SCAN, not its workflows/tasks —
			# don't cascade it or every child shows the scan description instead of its
			# own (see the same guard in Workflow.build_celery_workflow).
			run_opts.pop('description', None)
			run_opts['no_poll'] = True
			run_opts['caller'] = 'Scan'
			run_opts['has_parent'] = True
			run_opts['enable_reports'] = False
			run_opts['print_profiles'] = False
			run_opts['reports_folder'] = str(self.reports_folder)
			opts = merge_opts(scan_opts, workflow_opts, run_opts)
			name = name.split('/')[0]
			config = TemplateLoader(name=f'workflow/{name}')
			if not config:
				raise ValueError(f'Workflow {name} not found')

			# Skip workflow if condition is not met
			condition = workflow_opts.pop('if', None) if workflow_opts else None
			local_ns = {'opts': DotMap(opts)}
			if condition and not safe_eval_condition(condition, local_ns, {'len': len}):
				self.add_result(Info(message=f'Skipped workflow {name} because condition is not met: {condition}'))
				continue

			# Skip a disabled workflow: the rest of the scan still runs
			if is_disabled(name, 'workflow'):
				self.add_result(Warning(message=f'Skipped workflow {name}: {disabled_message("workflow", name)}'))
				continue

			# Build workflow
			workflow = Workflow(
				config,
				self.inputs,
				run_opts=opts,
				hooks=self._hooks,
				context=self.context.copy()
			)
			# The scan's first (non-skipped) workflow only ever receives the
			# scan-start's empty results, so its start marker is light too — route
			# it to `small` like the scan start. Later workflows accumulate results
			# and keep `results`/large. `light_start` changes only the queue, not the
			# `.s(self)` result forwarding.
			first_workflow = len(sigs) == 0
			celery_workflow = workflow.build_celery_workflow(
				chain_previous_results=True, light_start=first_workflow
			)
			for task_id, task_info in workflow.celery_ids_map.items():
				self.add_subtask(task_id, task_info['name'], task_info['descr'])
			sigs.append(celery_workflow)

		# Always a chain, even when every workflow was skipped (conditions or config): the scan
		# then just starts and completes with its skip messages
		return chain(
			mark_runner_started.si([], self).set(queue='small'),
			*sigs,
			mark_runner_completed.si([], self).set(queue='results'),
		)
