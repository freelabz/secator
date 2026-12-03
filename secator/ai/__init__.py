# secator/ai/__init__.py
"""AI module - first-class AI support for secator."""
import logging

from secator.config import CONFIG

# litellm logs whole requests at DEBUG and its loggers have no level of their own: they follow the root
# logger, which a worker sets to NOTSET. Set before any use of litellm (token counting comes before a call).
if "litellm.debug" not in CONFIG.debug:
	for name in ("LiteLLM", "litellm", "httpx"):
		logging.getLogger(name).setLevel(logging.WARNING)
