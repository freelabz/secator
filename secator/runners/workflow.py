from secator.config import CONFIG
from secator.runners._base import Runner


class Workflow(Runner):
	"""Workflow runner type. Carries workflow-level configuration; the Celery workflow is built by
	``secator.runners._builders.build_workflow`` (dispatched from ``Runner.build_celery_workflow``
	by ``config.type``)."""

	default_exporters = CONFIG.workflows.exporters
