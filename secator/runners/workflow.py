from dotmap import DotMap

from secator.config import CONFIG
from secator.output_types import Info
from secator.runners._base import Runner
from secator.runners._helpers import resolve_task_queue
from secator.runners.task import Task
from secator.safe_eval import safe_eval_condition
from secator.tree import build_runner_tree, walk_runner_tree
from secator.utils import merge_opts


class Workflow(Runner):

	default_exporters = CONFIG.workflows.exporters

	def build_celery_workflow(self, chain_previous_results=False, light_start=False):
		"""Build Celery workflow for workflow execution.

		Args:
			chain_previous_results (bool): Chain previous results.

		Returns:
			celery.Signature: Celery task signature.
		"""
		from celery import chain
		from secator.celery import mark_runner_started, mark_runner_completed, join_results

		# Prepare run options
		opts = self.run_opts.copy()
		opts.pop('output', None)
		opts.pop('no_poll', False)
		opts.pop('print_profiles', False)
		# Set hooks and reports
		self.enable_hooks = False   # Celery will handle hooks
		self.enable_reports = True  # Workflow will handle reports
		self.print_item = not self.sync

		# Get hooks
		hooks = self._hooks.get(Task, {})
		opts['hooks'] = hooks
		opts['context'] = self.context.copy()
		opts['reports_folder'] = str(self.reports_folder)
		opts['enable_reports'] = False  # Workflow will handle reports
		opts['enable_duplicate_check'] = False  # Workflow will handle duplicate check
		opts['has_parent'] = True
		opts['skip_if_no_inputs'] = True
		opts['caller'] = 'Workflow'

		# Remove workflow config prefix from opts
		for k, v in opts.copy().items():
			if k.startswith(self.config.name + '_'):
				opts[k.replace(self.config.name + '_', '')] = v

		# Options pinned in config (workflows.overrides.<workflow>) win over the run's own
		pinned = CONFIG.workflows.overrides.get(self.config.name) or {}
		opts.update(pinned.toDict() if hasattr(pinned, 'toDict') else pinned)

		# A workflow-level `description` (e.g. the AI's run_workflow description, or a
		# CLI `--description`) belongs to the WORKFLOW, not its tasks. Don't cascade it
		# into the child opts or it overrides every task's own YAML `description` (each
		# task shows the workflow description instead of "Detect services…" etc.). Must
		# come AFTER the prefix loop above, which would otherwise restore a
		# `<workflow_name>_description` back into `description`.
		opts.pop('description', None)

		# Remove dynamic opts from parent runner
		opts = {k: v for k, v in opts.items() if k not in self.dynamic_opts}

		# Build workflow tree
		tree = build_runner_tree(self.config)
		current_id = tree.root_nodes[0].id
		scope_id = None
		if chain_previous_results and self.dynamic_opts.get('targets_'):
			scope_id = current_id
			self.context['parent_scope'] = scope_id
		ix = 0
		sigs = []

		def process_task(node, force=False, parent_ix=None):
			from celery import chain, group
			from secator.utils import debug
			nonlocal ix
			sig = None

			if node.id is None:
				return

			if node.type == 'task':
				if node.parent.type == 'group' and not force:
					return

				# Skip task if condition is not met
				condition = node.opts.pop('if', None)
				local_ns = {'opts': DotMap(opts), 'targets': self.inputs}
				if condition:
					# debug(f'{node.id} evaluating {condition} with opts {opts}', sub=self.config.name)
					result = safe_eval_condition(condition, local_ns, {'len': len})
					if not result:
						debug(f'{node.id} skipped task because condition is not met: {condition}', sub=self.config.name)
						# Persisted to the store via the runner's on_item hook.
						self.add_result(Info(message=f'Skipped task [bold gold3]{node.name}[/] because condition is not met: [bold green]{condition}[/]'))  # noqa: E501
						return

				# Get task class
				task = Task.get_task_class(node.name)

				# Skip a disabled task: the rest of the workflow still runs
				if task.__name__ in CONFIG.tasks.disabled:
					self.add_result(Info(message=f'Skipped task [bold gold3]{node.name}[/] because it is disabled (tasks.disabled)'))  # noqa: E501
					return

				# Merge task options (order of priority with overrides)
				task_opts = merge_opts(self.config.default_options.toDict(), node.opts, opts)

				# Create task signature
				task_opts['name'] = node.name
				task_opts['context'] = self.context.copy()
				task_opts['context']['node_id'] = node.id
				task_opts['context']['ancestor_id'] = current_id
				task_opts['node_chain_start'] = (ix == 0 or parent_ix == 0)
				task_opts['parent_scope'] = scope_id
				task_opts['aliases'] = [node.id, node.name]
				if task.__name__ != node.name:
					task_opts['aliases'].append(task.__name__)
				# Mint the child task's runner doc + id at build time so a
				# redelivered task reuses the same doc (see L2 / on_build).
				prev_enable_hooks = self.enable_hooks
				self.enable_hooks = True
				self.run_hooks('on_build', task_opts, sub='build')
				self.enable_hooks = prev_enable_hooks
				profile = resolve_task_queue(task, task_opts)
				sig = task.s(self.inputs, **task_opts).set(queue=profile)
				task_id = sig.freeze().task_id
				debug(f'{node.id} sig built ix: {ix}, parent_ix: {parent_ix}', sub=self.config.name)
				# debug(f'{node.id} opts', obj=task_opts, sub=f'workflow.{self.config.name}')
				debug(f'{node.id} ancestor id: {task_opts.get("context", {}).get("ancestor_id")}', sub=self.config.name)
				self.add_subtask(task_id, node.name, task_opts.get('description', ''))
				self.output_types.extend(task.output_types)
				ix += 1

			elif node.type == 'group' and node.children:
				parent_ix = ix
				tasks = [sig for sig in [process_task(child, force=True, parent_ix=parent_ix) for child in node.children] if sig]
				debug(f'{node.id} group built with {len(tasks)} tasks', sub=self.config.name)
				if len(tasks) == 1:
					debug(f'{node.id} downgraded group to task', sub=self.config.name)
					sig = tasks[0]
				elif len(tasks) > 1:
					sig = group(*tasks)
					last_sig = sigs[-1] if sigs else None
					if sig and isinstance(last_sig, group):  # cannot chain 2 groups without bridge task
						debug(f'{node.id} previous is group, adding bridge task join_results', sub=self.config.name)
						sigs.append(join_results.s())
				else:
					debug(f'{node.id} group built with 0 tasks', sub=self.config.name)
				ix += 1

			elif node.type == 'chain' and node.children:
				tasks = [sig for sig in [process_task(child, force=True, parent_ix=ix) for child in node.children] if sig]
				sig = chain(*tasks) if tasks else None
				debug(f'{node.id} chain built with {len(tasks)} tasks', sub=self.config.name)
				ix += 1

			if sig and node.parent.type != 'group':
				debug(f'{node.id} added to workflow', sub=self.config.name)
				sigs.append(sig)

			return sig

		walk_runner_tree(tree, process_task)

		# Build workflow chain with lifecycle management.
		# The start marker's pool: a start with no forwarded results — a parentless
		# workflow (`.si([], ...)`), or a scan's first workflow whose only upstream
		# is the scan-start's (empty) marker (`light_start`) — is light, so route it
		# to `small` (fast, warm capacity) instead of the memory-heavy `results`
		# pool (served by the large worker pool). This avoids a scale-from-zero node
		# provision just to mark the runner started. A workflow that chains
		# accumulated results keeps `results` for the memory headroom. `light_start`
		# only changes the queue — the `.s(self)` form still receives its forwarded
		# results, so nothing is dropped.
		start_queue = 'small' if (light_start or not chain_previous_results) else 'results'
		start_sig = mark_runner_started.si([], self, enable_hooks=True).set(queue=start_queue)
		if chain_previous_results:
			start_sig = mark_runner_started.s(self, enable_hooks=True).set(queue=start_queue)
		sig = chain(
			start_sig,
			*sigs,
			mark_runner_completed.s(self, enable_hooks=True).set(queue='results'),
		)
		return sig
