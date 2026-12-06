"""Celery-workflow builder strategies, one per runner type.

Each builder takes the runner and returns the Celery signature that runs it. They hold what used
to be the ``build_celery_workflow`` method bodies of the ``Task`` / ``Workflow`` / ``Scan``
subclasses: the base :class:`~secator.runners._base.Runner` now dispatches
``build_celery_workflow`` to one of these by ``config.type`` (``BUILDERS``), so a runner's type —
not its class — selects how its workflow is built. The former subclasses keep only type-specific
configuration (``default_exporters``) and handles (``Task.get_task_class``); they carry no build
behaviour of their own.

``runner`` is a plain parameter (never ``self``): the builder reads the runner's resolved state
(config, inputs, run_opts, context, hooks, reports_folder) and records subtasks on it.
"""
from dotmap import DotMap

from celery import chain
from secator.output_types import Info
from secator.runners._helpers import resolve_task_queue
from secator.safe_eval import safe_eval_condition
from secator.utils import merge_opts


def build_task(runner):
	"""Build the Celery workflow for a task runner: dispatch a single tool task via run_command."""
	from secator.celery import run_command
	from secator.runners.task import Task

	# Get task class
	task_cls = Task.get_task_class(runner.config.name)

	# Run opts
	opts = runner.run_opts.copy()
	opts.pop('output', None)
	opts.pop('profiles', None)
	opts.pop('no_poll', False)

	# Set output types
	runner.output_types = task_cls.output_types

	# Set hooks and reports
	runner.enable_hooks = False   # Celery will handle hooks
	runner.enable_reports = runner.run_opts.get('enable_reports', True)  # Task will handle reports

	# Get hooks
	hooks = runner._hooks.get(Task, {})
	opts['hooks'] = hooks
	opts['context'] = runner.context.copy()
	opts['reports_folder'] = str(runner.reports_folder)

	# Task class will handle those
	opts['enable_reports'] = False
	opts['enable_profiles'] = False
	opts['enable_duplicate_check'] = False
	opts['print_start'] = False
	opts['print_end'] = False
	opts['print_target'] = False
	# The worker-side task IS this runner (same doc), so it keeps this runner's parent link:
	# a task started by another runner stays a child when it runs in a worker.
	opts['has_parent'] = runner.has_parent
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
	sig = run_command.si([], runner.config.name, runner.inputs, opts).set(queue=profile)
	task_id = sig.freeze().task_id
	runner.add_subtask(task_id, runner.config.name, runner.description)
	return chain(sig)


def build_workflow(runner, chain_previous_results=False, light_start=False):
	"""Build the Celery workflow for a workflow runner: the task tree as a chord/group/chain.

	Args:
		chain_previous_results (bool): Chain previous results.
		light_start (bool): Route the start marker to the light pool.

	Returns:
		celery.Signature: Celery task signature.
	"""
	from celery import chain
	from secator.celery import mark_runner_started, mark_runner_completed, join_results
	from secator.runners.task import Task
	from secator.tree import build_runner_tree, walk_runner_tree

	# Prepare run options
	opts = runner.run_opts.copy()
	opts.pop('output', None)
	opts.pop('no_poll', False)
	opts.pop('print_profiles', False)
	# Set hooks and reports
	runner.enable_hooks = False   # Celery will handle hooks
	runner.enable_reports = True  # Workflow will handle reports
	runner.print_item = not runner.sync

	# Get hooks
	hooks = runner._hooks.get(Task, {})
	opts['hooks'] = hooks
	opts['context'] = runner.context.copy()
	opts['reports_folder'] = str(runner.reports_folder)
	opts['enable_reports'] = False  # Workflow will handle reports
	opts['enable_duplicate_check'] = False  # Workflow will handle duplicate check
	opts['has_parent'] = True
	opts['skip_if_no_inputs'] = True
	opts['caller'] = 'Workflow'

	# Remove workflow config prefix from opts
	for k, v in opts.copy().items():
		if k.startswith(runner.config.name + '_'):
			opts[k.replace(runner.config.name + '_', '')] = v

	# A workflow-level `description` (e.g. the AI's run_workflow description, or a
	# CLI `--description`) belongs to the WORKFLOW, not its tasks. Don't cascade it
	# into the child opts or it overrides every task's own YAML `description` (each
	# task shows the workflow description instead of "Detect services…" etc.). Must
	# come AFTER the prefix loop above, which would otherwise restore a
	# `<workflow_name>_description` back into `description`.
	opts.pop('description', None)

	# Remove dynamic opts from parent runner
	opts = {k: v for k, v in opts.items() if k not in runner.dynamic_opts}

	# Build workflow tree
	tree = build_runner_tree(runner.config)
	current_id = tree.root_nodes[0].id
	scope_id = None
	if chain_previous_results and runner.dynamic_opts.get('targets_'):
		scope_id = current_id
		runner.context['parent_scope'] = scope_id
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
			local_ns = {'opts': DotMap(opts), 'targets': runner.inputs}
			if condition:
				# debug(f'{node.id} evaluating {condition} with opts {opts}', sub=runner.config.name)
				result = safe_eval_condition(condition, local_ns, {'len': len})
				if not result:
					debug(f'{node.id} skipped task because condition is not met: {condition}', sub=runner.config.name)
					# Persisted to the store via the runner's on_item hook.
					runner.add_result(Info(message=f'Skipped task [bold gold3]{node.name}[/] because condition is not met: [bold green]{condition}[/]'))  # noqa: E501
					return

			# Get task class
			task = Task.get_task_class(node.name)

			# Merge task options (order of priority with overrides)
			task_opts = merge_opts(runner.config.default_options.toDict(), node.opts, opts)

			# Create task signature
			task_opts['name'] = node.name
			task_opts['context'] = runner.context.copy()
			task_opts['context']['node_id'] = node.id
			task_opts['context']['ancestor_id'] = current_id
			task_opts['node_chain_start'] = (ix == 0 or parent_ix == 0)
			task_opts['parent_scope'] = scope_id
			task_opts['aliases'] = [node.id, node.name]
			if task.__name__ != node.name:
				task_opts['aliases'].append(task.__name__)
			# Mint the child task's runner doc + id at build time so a
			# redelivered task reuses the same doc (see L2 / on_build).
			prev_enable_hooks = runner.enable_hooks
			runner.enable_hooks = True
			runner.run_hooks('on_build', task_opts, sub='build')
			runner.enable_hooks = prev_enable_hooks
			profile = resolve_task_queue(task, task_opts)
			sig = task.s(runner.inputs, **task_opts).set(queue=profile)
			task_id = sig.freeze().task_id
			debug(f'{node.id} sig built ix: {ix}, parent_ix: {parent_ix}', sub=runner.config.name)
			# debug(f'{node.id} opts', obj=task_opts, sub=f'workflow.{runner.config.name}')
			debug(f'{node.id} ancestor id: {task_opts.get("context", {}).get("ancestor_id")}', sub=runner.config.name)
			runner.add_subtask(task_id, node.name, task_opts.get('description', ''))
			runner.output_types.extend(task.output_types)
			ix += 1

		elif node.type == 'group' and node.children:
			parent_ix = ix
			tasks = [sig for sig in [process_task(child, force=True, parent_ix=parent_ix) for child in node.children] if sig]  # noqa: E501
			debug(f'{node.id} group built with {len(tasks)} tasks', sub=runner.config.name)
			if len(tasks) == 1:
				debug(f'{node.id} downgraded group to task', sub=runner.config.name)
				sig = tasks[0]
			elif len(tasks) > 1:
				sig = group(*tasks)
				last_sig = sigs[-1] if sigs else None
				if sig and isinstance(last_sig, group):  # cannot chain 2 groups without bridge task
					debug(f'{node.id} previous is group, adding bridge task join_results', sub=runner.config.name)
					sigs.append(join_results.s())
			else:
				debug(f'{node.id} group built with 0 tasks', sub=runner.config.name)
			ix += 1

		elif node.type == 'chain' and node.children:
			tasks = [sig for sig in [process_task(child, force=True, parent_ix=ix) for child in node.children] if sig]
			sig = chain(*tasks) if tasks else None
			debug(f'{node.id} chain built with {len(tasks)} tasks', sub=runner.config.name)
			ix += 1

		if sig and node.parent.type != 'group':
			debug(f'{node.id} added to workflow', sub=runner.config.name)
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
	start_sig = mark_runner_started.si([], runner, enable_hooks=True).set(queue=start_queue)
	if chain_previous_results:
		start_sig = mark_runner_started.s(runner, enable_hooks=True).set(queue=start_queue)
	sig = chain(
		start_sig,
		*sigs,
		mark_runner_completed.s(runner, enable_hooks=True).set(queue='results'),
	)
	return sig


def build_scan(runner):
	"""Build the Celery workflow for a scan runner: a chain of its workflows with lifecycle markers.

	Returns:
		celery.Signature: Celery task signature.
	"""
	from celery import chain
	from secator.celery import mark_runner_started, mark_runner_completed
	from secator.runners.workflow import Workflow
	from secator.template import TemplateLoader

	# A scan-level `description` belongs to the SCAN, not its workflows/tasks. Drop it
	# from a COPY of the scan options (never mutate runner.config.options) so merge_opts
	# below can't cascade it; a `description` set explicitly on a workflow is kept.
	scan_opts = {k: v for k, v in runner.config.options.items() if k != 'description'}

	# Set hooks and reports
	runner.enable_hooks = False   # Celery will handle hooks
	runner.enable_reports = True  # Workflow will handle reports
	runner.print_item = not runner.sync

	# Build chain of workflows
	sigs = []
	sig = None
	for name, workflow_opts in runner.config.workflows.items():
		run_opts = runner.run_opts.copy()
		run_opts.pop('profiles', None)
		# A scan-level `description` belongs to the SCAN, not its workflows/tasks —
		# don't cascade it or every child shows the scan description instead of its
		# own (see the same guard in build_workflow).
		run_opts.pop('description', None)
		run_opts['no_poll'] = True
		run_opts['caller'] = 'Scan'
		run_opts['has_parent'] = True
		run_opts['enable_reports'] = False
		run_opts['print_profiles'] = False
		run_opts['reports_folder'] = str(runner.reports_folder)
		opts = merge_opts(scan_opts, workflow_opts, run_opts)
		name = name.split('/')[0]
		config = TemplateLoader(name=f'workflow/{name}')
		if not config:
			raise ValueError(f'Workflow {name} not found')

		# Skip workflow if condition is not met
		condition = workflow_opts.pop('if', None) if workflow_opts else None
		local_ns = {'opts': DotMap(opts)}
		if condition and not safe_eval_condition(condition, local_ns, {'len': len}):
			runner.add_result(Info(message=f'Skipped workflow {name} because condition is not met: {condition}'))
			continue

		# Build workflow
		workflow = Workflow(
			config,
			runner.inputs,
			run_opts=opts,
			hooks=runner._hooks,
			context=runner.context.copy()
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
			runner.add_subtask(task_id, task_info['name'], task_info['descr'])
		sigs.append(celery_workflow)

	if sigs:
		sig = chain(
			mark_runner_started.si([], runner).set(queue='small'),
			*sigs,
			mark_runner_completed.si([], runner).set(queue='results'),
		)
	return sig


# Runner.build_celery_workflow dispatches to one of these by config.type. A type absent here
# (e.g. the bare Command leaf, the Celery wrapper) keeps the base NotImplementedError.
BUILDERS = {
	'task': build_task,
	'workflow': build_workflow,
	'scan': build_scan,
}
