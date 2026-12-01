"""Which mode a user message asks for, in a conversation whose mode follows it."""
import re

from secator.ai.prompts import MODES, normalize_mode

# Cues of the deterministic pass. Only a message with cues for one of scan / chat and none about
# exploitation is settled here: anything else goes to the intent model.
_SCAN_CUES = (
	"scan", "pentest", "pen test", "enumerate", "enumeration", "recon",
	"brute", "bruteforce", "fuzz", "attack", "nmap", "nuclei", "subdomain", "hack",
)
_CHAT_CUES = (
	"summarize", "summary", "explain", "what is", "what are", "what's",
	"how do", "how does", "tell me", "describe", "list the", "show me", "?",
)
_EXPLOIT_CUES = ("exploit", "poc", "proof of concept", "cve-", "vulnerabilit")
# Finding, ranking or listing vulnerabilities is a question, even about "exploitable" ones.
_DISCOVERY_CUES = ("top ", "find ", "which ", "identify", "rank", "how many", "list", "search for", "look for")
# Exploiting as a verb: "exploitable" and "compromised" do not match.
_ACTIVE_EXPLOIT_RE = re.compile(r'\b(?:exploit|pwn|compromise|weaponize)\b')
# Modes that act on targets: a conversation that reached one is not sent back to read-only chat by a question.
_ACTION_MODES = ("scan", "exploit")


def fast_detect_mode(prompt):
	"""``scan`` or ``chat`` for a message that is plainly one of them, else None."""
	text = (prompt or "").strip().lower()
	if not text:
		return "chat"
	has_scan = any(cue in text for cue in _SCAN_CUES)
	has_chat = any(cue in text for cue in _CHAT_CUES)
	if any(cue in text for cue in _EXPLOIT_CUES):
		discovery = has_chat or any(cue in text for cue in _DISCOVERY_CUES)
		return "chat" if discovery and not (has_scan or _ACTIVE_EXPLOIT_RE.search(text)) else None
	if has_scan != has_chat:
		return "scan" if has_scan else "chat"
	return None


def detect_mode(prompt, current, classify):
	"""``(mode, notice)`` for a user message; ``classify(prompt)`` asks the intent model and returns its ``Reply``."""
	mode = fast_detect_mode(prompt)
	notice = f"Detected intent: {mode} (fast-path)"
	if not mode:
		reply = classify(prompt)
		mode = normalize_mode(reply.content)
		notice = f"Detected intent: {mode}"
		if reply.stop != "end":
			mode, notice = "chat", 'Could not detect mode using LLM. Falling back to "chat" mode.'
		elif mode not in MODES:
			mode, notice = current or "chat", ""
	if mode == "chat" and current in _ACTION_MODES:
		return current, f"Keeping {current} mode (auto won't de-escalate to chat)"
	return mode, notice
