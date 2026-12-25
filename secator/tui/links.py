"""Ctrl+click targets for the secator TUI: the URL or file path under the mouse.

Textual captures the mouse, so the terminal's own Ctrl+click on links never fires. The app
resolves the word under a Ctrl+click itself (``target_at``) and opens it with the system
handler (``open_target``).

Pure stdlib, no Textual import, so it is unit-testable on its own.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

URL = re.compile(r"(?:https?|file)://[^\s<>\"'`]+")
WORD = re.compile(r"[^\s<>\"'`()\[\]{},;│]+")
TRAILING = ".,:;!?'\")]}>"
LINE_SUFFIX = re.compile(r"(?::\d+){1,2}$")   # /path/file.py:12[:5]


def _span_at(pattern, text: str, index: int):
	for match in pattern.finditer(text):
		if match.start() <= index < match.end():
			return match.group()
	return None


def _strip_url(url: str) -> str:
	# trailing punctuation ends a sentence, not the URL; a ")" stays when the URL opened one
	while url and url[-1] in TRAILING and not (url[-1] == ")" and url.count("(") >= url.count(")")):
		url = url[:-1]
	return url


def target_at(text: str, index: int) -> str | None:
	"""The URL, or the existing absolute / ``~/`` path, at character ``index`` of ``text``."""
	url = _span_at(URL, text, index)
	if url:
		return _strip_url(url)
	word = _span_at(WORD, text, index)
	if not word or not word.startswith(("/", "~")):
		return None
	word = word.rstrip(TRAILING)
	for path in (word, LINE_SUFFIX.sub("", word)):
		path = os.path.expanduser(path)
		if os.path.isabs(path) and os.path.exists(path):
			return path
	return None


def open_target(target: str) -> None:
	"""Open a URL in the browser, or a file / directory with its default application,
	detached and silent so nothing it prints lands on the TUI."""
	if sys.platform == "win32":
		os.startfile(target)  # noqa: S606
		return
	opener = "open" if sys.platform == "darwin" else "xdg-open"
	subprocess.Popen(
		[opener, target], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
		start_new_session=True)
