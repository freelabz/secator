import logging

from secator.config import CONFIG
from secator.runners._base import Runner


logger = logging.getLogger(__name__)


class Scan(Runner):
	"""Scan runner type. Carries scan-level configuration; the Celery workflow is built by
	``secator.runners._builders.build_scan`` (dispatched from ``Runner.build_celery_workflow`` by
	``config.type``)."""

	default_exporters = CONFIG.scans.exporters
