import copy
import hashlib
import os
import re
from collections.abc import MutableMapping
from pathlib import Path
from subprocess import call, DEVNULL
from typing import Any, Dict, List, Literal, Optional
from typing_extensions import Annotated, Self
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import validators
import shutil
import yaml
from dotenv import find_dotenv, load_dotenv
from dotmap import DotMap
from pydantic import AfterValidator, BaseModel, Field, model_validator, ValidationError

from secator.requests import fetch, get_session, requests
from secator.rich import console, console_stdout

load_dotenv(find_dotenv(usecwd=True), override=False)

Directory = Annotated[Path, AfterValidator(lambda v: v.expanduser())]
StrExpandHome = Annotated[str, AfterValidator(lambda v: v.replace('~', str(Path.home())))]

ROOT_FOLDER = Path(__file__).parent.parent
LIB_FOLDER = ROOT_FOLDER / 'secator'
CONFIGS_FOLDER = LIB_FOLDER / 'configs'
DATA_FOLDER = os.environ.get('SECATOR_DIRS_DATA') or str(Path.home() / '.secator')

# SECATOR_* environment variables that secator reads directly (os.environ), not through the config
# model. apply_env_overrides skips them silently instead of reporting an unknown config key.
NON_CONFIG_ENV_VARS = frozenset({
	'SECATOR_AI_TOOLS_DIRS',  # extra AI tool directories (secator.loader)
	'SECATOR_AI_SANDBOX_IMAGE',  # --isolated sandbox overrides (secator.ai.tools._sandbox)
	'SECATOR_AI_SANDBOX_MEMORY',
	'SECATOR_AI_SANDBOX_NETWORK',
	'SECATOR_AI_SANDBOX_PACKAGES',
	'SECATOR_AI_SANDBOX_PIDS',
	'SECATOR_PACKAGE_MANAGER',  # package manager override (secator.installer)
})

# String values accepted for boolean config keys (case-insensitive).
TRUE_VALUES = frozenset({'true', 't', '1', 'yes', 'y', 'on'})
FALSE_VALUES = frozenset({'false', 'f', '0', 'no', 'n', 'off', ''})

USER_AGENTS = {
	'chrome_134.0_win10': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36',  # noqa: E501
	'chrome_134.0_macos': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36',  # noqa: E501
}


_ROUTES_WARNED = False

# Config keys removed because nothing read them. A config file (or SECATOR_* env var) that still sets one
# keeps loading: the key is dropped with a one-time notice instead of failing schema validation.
DEPRECATED_KEYS = {
	'dirs.celery': 'unused',
	'dirs.performance': 'unused',
	'dirs.queries': 'unused, saved queries live in the "queries" key',
	'cli.record': 'unused',
	'runners.skip_exploit_search': 'unused',
	'wordlists.lists': 'unused, use wordlists.templates',
	'addons.gdrive.enabled': 'unused, the gdrive exporter is selected with -o gdrive',
	'addons.gcs.enabled': 'unused, the gcs driver is selected with --driver gcs or drivers.defaults',
	'addons.worker': 'unused, worker support only requires the worker extra',
	'addons.mongodb.update_frequency': 'unused, use runners.backend_update_frequency',
	'addons.sqlite.enabled': 'unused, the sqlite driver is selected with --driver sqlite or drivers.defaults',
	'addons.ai.enabled': 'unused, AI support only requires the ai extra',
	'addons.ai.max_tokens': 'unused',
	'addons.ai.max_results': 'unused',
	'addons.discord.enabled': 'unused, the discord driver is selected with --driver discord or drivers.defaults',
	'addons.api.enabled': 'unused, the api driver is selected with --driver api or drivers.defaults',
	'addons.mongodb.enabled': 'unused, extended Celery task results are stored with celery.result_extended',
}
DEPRECATED_ENV_VARS = {'SECATOR_' + key.upper().replace('.', '_'): key for key in DEPRECATED_KEYS}
DEPRECATED_ENV_VARS['SECATOR_ADDONS_WORKER_ENABLED'] = 'addons.worker'
_DEPRECATED_WARNED = set()


def _warn_deprecated_key(key, source=None):
	if key in _DEPRECATED_WARNED:
		return
	_DEPRECATED_WARNED.add(key)
	where = f' ({source})' if source else ''
	console.print(f'[bold orange1]Config key "{key}"{where} is deprecated and ignored: {DEPRECATED_KEYS[key]}.[/]')


def _drop_deprecated_keys(data):
	"""Remove deprecated keys from a config dict in place, warning once per key.

	Args:
		data (dict): Config data.

	Returns:
		bool: True if a key was removed.
	"""
	removed = False
	for key in DEPRECATED_KEYS:
		*parents, leaf = key.split('.')
		node = data
		for part in parents:
			node = node.get(part) if isinstance(node, dict) else None
			if node is None:
				break
		if isinstance(node, dict) and leaf in node:
			del node[leaf]
			_warn_deprecated_key(key)
			removed = True
	return removed


def _warn_routes_deprecated():
	global _ROUTES_WARNED
	if _ROUTES_WARNED:
		return
	_ROUTES_WARNED = True
	console.print(
		'[bold orange1]Config key "workspaces.routes" is deprecated and ignored: pass -ws <workspace> instead.[/]')


# Credential fields. Marked at schema level so display paths (`secator config get`, `config default`, ...)
# mask them; code reading CONFIG still gets the real value. Name-based matching (is_secret_key) is the
# fallback for free-form dict values such as tasks.overrides.<task>.<attr>.
Secret = Annotated[str, Field(json_schema_extra={'secret': True})]

SECRET_MASK = '********'
_SECRET_NAME_REGEX = re.compile(
	r'(^|_)(key|apikey|token|secret|password|passwd|pwd|credentials?|auth|private_key)(_|$)', re.IGNORECASE)
_NON_SECRET_NAME_SUFFIXES = ('_path', '_file', '_endpoint', '_name', '_id')


def is_secret_key(name):
	"""Return True if a config key name looks like it holds a credential.

	Args:
		name (str): Key name (last segment of a dotted path).

	Returns:
		bool: True if the name matches a secret pattern.
	"""
	name = str(name)
	if name.lower().endswith(_NON_SECRET_NAME_SUFFIXES):
		return False
	return bool(_SECRET_NAME_REGEX.search(name))


def mask_secret(value):
	"""Mask a secret value, keeping a short hint for long values (first 5 and last 4 chars).

	Args:
		value (str): Secret value.

	Returns:
		str: Masked value ('' stays '').
	"""
	if not isinstance(value, str) or not value:
		return value
	if len(value) < 20:
		return SECRET_MASK
	return f'{value[:5]}...{value[-4:]}'


def mask_url(value):
	"""Mask credentials embedded in a URL (userinfo and secret-named query parameters).

	Args:
		value (str): URL-like string.

	Returns:
		str: URL with credentials replaced by a mask, or the input unchanged if it is not a URL.
	"""
	if not isinstance(value, str) or '://' not in value:
		return value
	try:
		parts = urlsplit(value)
	except ValueError:
		return value
	netloc = parts.netloc
	if '@' in netloc:
		# Mask the whole userinfo: either component can carry the credential (e.g. `TOKEN:x-oauth-basic@`).
		_, host = netloc.rsplit('@', 1)
		netloc = f'{SECRET_MASK}@{host}'
	query = parts.query
	if query:
		pairs = parse_qsl(query, keep_blank_values=True)
		if any(is_secret_key(k) for k, _ in pairs):
			query = urlencode([(k, SECRET_MASK if is_secret_key(k) and v else v) for k, v in pairs], safe='*')
	if netloc == parts.netloc and query == parts.query:
		return value
	return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


def _schema_secret_paths(model, prefix=()):
	"""Collect dotted paths of fields marked as secret in a pydantic model tree."""
	paths = set()
	for name, field in model.model_fields.items():
		path = prefix + (name,)
		extra = field.json_schema_extra
		if isinstance(extra, dict) and extra.get('secret'):
			paths.add('.'.join(path))
		annotation = field.annotation
		if isinstance(annotation, type) and issubclass(annotation, BaseModel):
			paths |= _schema_secret_paths(annotation, path)
	return paths


def mask_secrets(data, path=(), sensitive=False):
	"""Return a copy of config data with every secret value masked, for display only.

	A value is masked when its field is marked as Secret in the schema or its key name looks like a
	credential (see is_secret_key). Credentials embedded in URLs are masked in every string value.

	Args:
		data (Any): Config data (dict / list / scalar).
		path (tuple): Dotted path of `data` within the config, e.g. ('addons', 'ai').
		sensitive (bool): `data` sits under a secret key (e.g. `credentials: {...}`): mask all its strings.

	Returns:
		Any: Masked copy of `data`.
	"""
	# Check every segment: a dotted key (`config get a.credentials.value`) arrives as one multi-segment step.
	sensitive = sensitive or any(
		is_secret_key(part) or '.'.join(path[:i + 1]) in SECRET_PATHS for i, part in enumerate(path))
	if isinstance(data, MutableMapping):
		return {k: mask_secrets(v, path + tuple(str(k).split('.')), sensitive) for k, v in data.items()}
	if isinstance(data, (list, tuple)):
		return type(data)(mask_secrets(v, path, sensitive) for v in data)
	if isinstance(data, str) and data:
		return mask_secret(data) if sensitive else mask_url(data)
	return data


class StrictModel(BaseModel, extra='forbid'):
	pass


class Directories(StrictModel):
	bin: Directory = Path.home() / '.local' / 'bin'
	share: Directory = Path.home() / '.local' / 'share'
	data: Directory = Path(DATA_FOLDER)
	templates: Directory = ''
	reports: Directory = ''
	wordlists: Directory = ''
	cves: Directory = ''
	payloads: Directory = ''
	revshells: Directory = ''
	celery_data: Directory = ''
	celery_results: Directory = ''

	@model_validator(mode='after')
	def set_default_folders(self) -> Self:
		"""Set folders to be relative to the data folders if they are unspecified in config."""
		for folder in ['templates', 'reports', 'wordlists', 'cves', 'payloads', 'revshells', 'celery_data', 'celery_results']:
			rel_target = '/'.join(folder.split('_'))
			val = getattr(self, folder) or self.data / rel_target
			setattr(self, folder, val)
		return self


class Celery(StrictModel):
	broker_url: str = 'filesystem://'
	broker_pool_limit: int = 10
	broker_connection_timeout: float = 4.0
	broker_visibility_timeout: int = 3600
	broker_transport_options: str = ''
	override_default_logging: bool = True
	result_backend: StrExpandHome = ''
	result_backend_transport_options: str = ''
	result_expires: int = 86400  # 1 day
	# Store task name, args, kwargs, worker, retries and queue alongside each result. Nothing in secator reads them.
	result_extended: bool = False
	# Interval (seconds) for the redis result-backend health check; 0 disables it.
	# MUST stay 0: Celery's redis ResultConsumer drives a single pubsub connection and
	# issues a SUBSCRIBE/UNSUBSCRIBE on it per task result. When redis-py's health check
	# is enabled (> 0) it reads pending responses off that same connection and raises
	# `redis.exceptions.PubSubError: A non health check response was cleaned ...` the moment
	# it meets an UNSUBSCRIBE confirmation instead of its PING reply — aborting the workflow
	# mid-chord. A reaped idle result connection is already handled by result_backend_always_retry
	# (it reconnects and retries store_result), so the health check is redundant here.
	redis_backend_health_check_interval: int = 0
	task_acks_late: bool = False
	task_send_sent_event: bool = False
	task_reject_on_worker_lost: bool = False
	task_max_retries: int = Field(default=-1, ge=-1)  # max worker-loss redeliveries before abandon (-1 = disabled)
	task_max_timeout: int = -1
	task_memory_limit_mb: int = -1
	worker_max_tasks_per_child: int = 20
	worker_prefetch_multiplier: int = 1
	worker_send_task_events: bool = False
	worker_kill_after_task: bool = False
	worker_kill_after_idle_seconds: int = -1
	worker_command_verbose: bool = False
	# Cancel (and redeliver, with acks_late) a worker's in-flight tasks when it loses the broker
	# connection, instead of letting them run detached as zombies. Part of the OOM/eviction
	# robustness layer; enable in deployment alongside task_acks_late + task_reject_on_worker_lost.
	worker_cancel_long_running_tasks_on_connection_loss: bool = False


class Cli(StrictModel):
	github_token: Secret = os.environ.get('GITHUB_TOKEN', '')
	stdin_timeout: int = 1000
	show_http_response_headers: bool = False
	show_command_output: bool = False
	exclude_http_response_headers: List[str] = ['connection', 'content_type', 'content_length', 'date', 'server']
	date_format: str = '%m/%d/%Y'  # US, use "%d/%m/%Y" for EUROPEAN format
	check_updates: bool = True


class Runners(StrictModel):
	input_chunk_size: int = 100
	progress_update_frequency: int = 20
	stat_update_frequency: int = 20
	# Also emit a Stat for the worker process itself (the process running the task), as an extra
	# root above the command in the stat tree. Meant for a 1-task-per-worker setup, where the
	# subtree total then reflects the task's full footprint including the worker; off by default
	# (in a shared/CLI process the worker's memory isn't attributable to one task).
	monitor_worker: bool = False
	backend_update_frequency: int = 5
	poll_frequency: int = 5
	skip_cve_search: bool = False
	skip_cve_low_confidence: bool = False
	remove_duplicates: bool = False
	threads: int = 50
	prompt_timeout: int = 20
	chunk_rate_limit: bool = True
	show_subtasks: bool = False  # show non-chunk subtasks in the CLI progress panel of Celery runs


class Security(StrictModel):
	allow_local_file_access: bool = True
	auto_install_commands: bool = True
	force_source_install: bool = False
	prompt_sudo_password: bool = True
	sudo_password: Secret = ''  # non-interactive sudo password (e.g. SECATOR_SECURITY_SUDO_PASSWORD) for headless workers
	shell_isolated: bool = False  # default for the AI task's --isolated (run_shell in a Docker sandbox); set SECATOR_SECURITY_SHELL_ISOLATED=1 on sandboxed workers  # noqa: E501
	shell_default_timeout: int = 30  # default timeout (s) for an AI run_shell command, so an interactive user doesn't wait forever; the model may raise its per-command timeout up to celery.task_max_timeout (SECATOR_SECURITY_SHELL_DEFAULT_TIMEOUT)  # noqa: E501
	scope_hard_deny: bool = False  # when set (SECATOR_SECURITY_SCOPE_HARD_DENY=1) an out-of-scope AI network target is denied outright instead of prompting for approval  # noqa: E501


class HTTP(StrictModel):
	socks5_proxy: str = ''
	http_proxy: str = ''
	store_responses: bool = True
	response_max_size_bytes: int = 100000  # 100KB
	proxychains_command: str = 'proxychains'
	freeproxy_timeout: int = 1
	default_header: str = 'User-Agent: ' + USER_AGENTS['chrome_134.0_win10']


# The json driver writes each runner's report.json live (findings + execution types), so the
# end-of-run JSON exporter is redundant — and worse, it overwrites the driver's richer live file
# with a findings-only snapshot. Drop json from the default exporters (still available via
# `-o json`); report.json now comes from the json driver.
class Tasks(StrictModel):
	exporters: List[str] = ['csv', 'txt', 'markdown']
	overrides: Dict[str, Dict[str, Any]] = {}


class Workflows(StrictModel):
	exporters: List[str] = ['csv', 'txt', 'markdown']
	overrides: Dict[str, Dict[str, Any]] = {}


class Scans(StrictModel):
	exporters: List[str] = ['csv', 'txt', 'markdown']
	overrides: Dict[str, Dict[str, Any]] = {}


class Profiles(StrictModel):
	defaults: List[str] = []


class Drivers(StrictModel):
	defaults: List[str] = []


class Workspace(StrictModel):
	current: str = ''
	profiles: Dict[str, List[str]] = {}


class Payloads(StrictModel):
	templates: Dict[str, str] = {
		'lse': 'https://github.com/diego-treitos/linux-smart-enumeration/releases/latest/download/lse.sh',
		'linpeas': 'https://github.com/carlospolop/PEASS-ng/releases/latest/download/linpeas.sh',
		'sudo_killer': 'https://github.com/TH3xACE/SUDO_KILLER/archive/refs/heads/V3.zip',
	}


class Wordlists(StrictModel):
	defaults: Dict[str, str] = {'http': 'bo0m_fuzz', 'dns': 'combined_subdomains', 'http_params': 'burp-parameter-names'}
	templates: Dict[str, str] = {
		'bo0m_fuzz': 'https://raw.githubusercontent.com/Bo0oM/fuzz.txt/master/fuzz.txt',
		'combined_subdomains': 'https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/combined_subdomains.txt',  # noqa: E501
		'directory_list_small': 'https://gist.githubusercontent.com/sl4v/c087e36164e74233514b/raw/c51a811c70bbdd87f4725521420cc30e7232b36d/directory-list-2.3-small.txt',  # noqa: E501
		'burp-parameter-names': 'https://raw.githubusercontent.com/danielmiessler/SecLists/refs/heads/master/Discovery/Web-Content/burp-parameter-names.txt',  # noqa: E501
	}


class GoogleDriveAddon(StrictModel):
	drive_parent_folder_id: str = ''
	credentials_path: str = ''


class GoogleCloudStorageAddon(StrictModel):
	bucket_name: str = ''
	credentials_path: str = ''


class MongodbAddon(StrictModel):
	url: str = 'mongodb://localhost'
	max_pool_size: int = 10
	server_selection_timeout_ms: int = 5000
	max_items: int = -1
	# Output types that are execution metadata, not dedupable findings: they are
	# stamped `_tagged: True` on insert (never enter the untagged backlog) and
	# skipped by tag_duplicates. Keep in sync with the downstream consumer's
	# DUPLICATE_EXCLUDE_TYPES (the value passed as tag_duplicates(exclude_types=...)).
	duplicate_exclude_types: List[str] = ['info', 'warning', 'error', 'stat']
	duplicate_main_copy_fields: List[str] = [
		'screenshot_path',
		'stored_response_path',
		'is_false_positive',
		'is_acknowledged',
		'verified',
		'verified_by',
		'verified_at',
		'fixed_at',
		'status',
		'tags',
		'poc',
	]


class SqliteAddon(StrictModel):
	path: str = ''
	busy_timeout_ms: int = 5000
	max_items: int = -1
	duplicate_main_copy_fields: List[str] = [
		'screenshot_path',
		'stored_response_path',
		'is_false_positive',
		'is_acknowledged',
		'verified',
		'verified_by',
		'verified_at',
		'fixed_at',
		'status',
		'tags',
		'poc',
	]


class VulnersAddon(StrictModel):
	enabled: bool = False
	api_key: Secret = ''


class WebSearchConfig(StrictModel):
	# Optional Tavily API key for the AI `web_search` tool's synthesized-answer engine.
	# When empty, web_search uses the keyless DuckDuckGo/Sploitus engines only.
	# Env: SECATOR_ADDONS_AI_WEB_SEARCH_TAVILY_API_KEY.
	tavily_api_key: Secret = ''


class AiProvider(StrictModel):
	"""One named model provider of ``addons.ai.providers``: its models are addressed as ``<id>/<model>``."""
	# A LiteLLM provider (anthropic, openai, ollama, gemini, mistral, ...: the model route) or a gateway of
	# the provider registry (secator/ai/providers.json, e.g. openrouter), which also gives the API base.
	# '' sends the model id as written (it carries its own route).
	type: str = ''
	api_base: str = ''  # https:// (http:// only for a bare localhost host); empty = the type's own
	auth: Literal['token', 'oauth2', 'none'] = 'token'
	api_key: Secret = ''  # token: the key; empty = `api_key_env`, then the type's usual env var (ANTHROPIC_API_KEY, ...)
	api_key_env: str = ''  # token: name of the env var holding the key
	# oauth2: client-credentials grant, as addons.ai.oauth2_* (the token is fetched and refreshed per provider).
	oauth2_endpoint: str = ''
	oauth2_client_id: str = ''
	oauth2_client_secret: Secret = ''
	oauth2_scope: str = ''
	default_model: str = ''  # model picked when only the provider is named
	models: List[str] = []   # offered when the provider cannot list its models


class AiAddon(StrictModel):
	api_key: Secret = ''
	api_base: str = ''
	# OAuth2 client-credentials token URL (https). When set, an access token is fetched from it
	# and used as the API key for `api_base` (leave `api_key` empty); it is refreshed before it
	# expires. Must be set explicitly: when empty, OAuth2 is not used (a warning is shown if a
	# client id/secret is set). Usual value: origin of `api_base` + `/oauth2/token`.
	# Env: SECATOR_ADDONS_AI_OAUTH2_ENDPOINT.
	oauth2_endpoint: str = ''
	oauth2_client_id: str = ''  # Env: SECATOR_ADDONS_AI_OAUTH2_CLIENT_ID
	oauth2_client_secret: Secret = ''  # Env: SECATOR_ADDONS_AI_OAUTH2_CLIENT_SECRET
	oauth2_scope: str = ''  # optional. Env: SECATOR_ADDONS_AI_OAUTH2_SCOPE
	# SECURITY (LLM CREDS): gate the "custom api_base needs a caller-supplied api_key"
	# rule; off = configured key is reused for any base.
	# Env: SECATOR_ADDONS_AI_CUSTOM_DISALLOW_CONFIG_TOKEN.
	custom_disallow_config_token: bool = False
	default_model: str = ''
	intent_model: str = ''  # empty: the main model
	# Named providers, each with its own endpoint and auth: a model is chosen as `<provider id>/<model>`
	# (--model, default_model, intent_model, fallback_model, /model). Any other model (no provider id, or a first
	# segment that is no provider id) goes, whole, to `default_provider`; with none, to the settings above.
	providers: Dict[str, AiProvider] = {}
	default_provider: str = ''
	# Extra (non-core) AI tools ALWAYS added on top of a mode's baseline for every AI run,
	# by tool name or fnmatch glob (e.g. `sysreptor_*`). A custom installation uses this to
	# make its own tools (loaded from the templates dir / `SECATOR_AI_TOOLS_DIRS` / a bundle)
	# part of the default set. Merged with (and deduplicated against) the run's `extra_tools`
	# option. An exact name must resolve to a loaded, valid tool or the run errors; a glob
	# expands to the matching EXTERNAL tools only (`*` = all of them) and only warns when it
	# matches none. Flat list (not keyed per mode): a mode still excludes any of them via its
	# `tools: ["!name"]`. Set with `secator config set addons.ai.extra_tools "sysreptor_*"`
	# (a comma-separated value sets several). Env: SECATOR_ADDONS_AI_EXTRA_TOOLS.
	extra_tools: List[str] = []
	temperature: float = 0.7
	# Model a turn the main model declines (safety refusal) is retried on once, with a notice.
	# Empty: no fallback. Uses the same api_base / credentials as the main model.
	fallback_model: str = ''
	max_tokens_total: int = 100000
	# Max agent loop iterations for an AI run. Env-overridable via
	# SECATOR_ADDONS_AI_MAX_ITERATIONS (autonomous exploitation needs many steps —
	# recon, clone/read a PoC, run, debug, retry). Mode configs impose a floor.
	# Set to -1 (or any value <= 0) to DISABLE the cap entirely: the run then continues
	# until the model sends `stop` — avoids killing the worker mid-exploit and losing
	# locally checked-out PoCs. On reaching the cap, the model is given one final turn to
	# stop gracefully (announcing the limit) so the user can resume with "continue".
	max_iterations: int = 100
	# Inside a worker, a child TASK an AI run starts runs in-process unless it is heavy or wide;
	# then it is dispatched to its own queue (like a workflow always is) and polled. Heavy = its
	# queue profile is in `dispatch_profiles`. Wide = it would be split into chunks for its
	# targets, or has more than `inline_max_targets` targets.
	dispatch_profiles: List[str] = ['large', 'extra_large']
	inline_max_targets: int = Field(default=10, ge=1)
	context_window: int = Field(default=128_000, ge=1)
	user_response_timeout: int = 600
	# Total seconds one LLM request may take before it is retried (not idle time: it caps the whole call, so a slow
	# local model answering a long turn may need this raised). A backstop for a hung connection.
	request_timeout: int = Field(default=300, ge=1)
	# Background jobs (background tool calls and subagents) running at once. Jobs have no timeout of their own.
	background_max_jobs: int = Field(default=3, ge=1)
	# Times a reply with text but no tool call is sent back once to the model ("make the tool
	# calls you announced, or call `stop`") before it ends the turn. Some models announce work
	# in text and stop there. Each nudge is one more LLM call, also after a real final answer.
	# Not applied in chat mode or to subagents. 0 disables. Env: SECATOR_ADDONS_AI_TEXT_ONLY_NUDGES.
	text_only_nudges: int = Field(default=1, ge=0)
	encrypt_pii: bool = True  # default of the ai task's --sensitive option
	# Extra exec wrappers (e.g. `firejail`) whose wrapped command the AI shell guardrails
	# unwrap and re-check, on top of the built-in ones (sudo, timeout, env, ...).
	# Env: SECATOR_ADDONS_AI_EXEC_WRAPPERS.
	exec_wrappers: List[str] = []
	# Max subagents ONE AI run may spawn in total, across all its turns (on top of the
	# per-turn fan-out cap). Past it, `run_subagent` is refused and the model is told to
	# do the remaining work itself. 0 disables subagents. Env: SECATOR_ADDONS_AI_MAX_SUBAGENTS.
	max_subagents: int = Field(default=10, ge=0)
	# A subagent runs non-interactively: an action needing approval is denied there. After this
	# many such denials in a row it stops and hands back what was blocked, so its parent can get
	# them approved (or do the work) instead of the subagent spending turns on actions that can
	# never pass. 0 never stops it. Env: SECATOR_ADDONS_AI_SUBAGENT_MAX_UNAPPROVED.
	subagent_max_unapproved: int = Field(default=3, ge=0)
	# --isolated sandbox container image. `{version}` is replaced at runtime with the running
	# secator version so the sandbox matches the client. Default is the release-published lite
	# tag (`freelabz/secator:<version>-lite`, see publish.yml). Env:
	# SECATOR_ADDONS_AI_ISOLATED_CONTAINER_IMAGE.
	isolated_container_image: str = 'freelabz/secator:{version}-lite'
	permissions: Dict = {
		'allow': [
			# Code hosts (GitHub, GitLab, Bitbucket) need no rule: the engine allows them unless a
			# deny rule or an out-of-scope entry names them.
			'target({targets})',
			# Public name servers a lookup may be sent to (`dig @1.1.1.1 name`): not targets.
			'resolver(1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9)',
			'read({workspace}/*,/dev/null,/tmp/*,/usr/share/wordlists/*,/usr/share/seclists/*,/usr/share/nmap/*,'
			'/etc/hosts,/etc/resolv.conf,/etc/os-release)',
			'write({workspace}/.outputs/*,/dev/null,/tmp/*)',
			'shell(curl,wget,dig,whois,host,nslookup,grep,cat,ls,head,tail,jq,wc,find,'
			'cd,git,diff,stat,du,df,tree,sort,uniq,cut,tr,echo,realpath,readlink,'
			'file,strings,xxd,base64,for,while,read,which,true,timeout,pwd,id,whoami,date,sleep,test,[,'
			'uname,hostname,sha256sum,sha1sum,md5sum,tar,unzip,'
			'tee,cp,mv,mkdir,touch,chmod,sed,awk,xargs,docker,printf,'
			'redis-cli,nc,ncat,nmap,sqlmap,nikto,gobuster,feroxbuster,ffuf,'
			'socat,telnet,openssl,ssh,scp,rsync,ping,traceroute,tcpdump,ss,netstat,'
			# secator itself and the tools it ships tasks for: their targets are read from the task definitions.
			'secator,httpx,httpx-toolkit,nuclei,subfinder,naabu,dnsx,katana,gau,gospider,cariddi,dalfox,arjun,'
			'x8,wafw00f,wpscan,wpprobe,testssl.sh,ssh-audit,fping,mapcidr,urlfinder,xurlfind3r,searchsploit,'
			'bup,getasn,jswhois,whoisdomain,h8mail,maigret,grype,trivy,gitleaks,trufflehog)',
			'task(*)',
			'workflow(*)',
		],
		'deny': [
			'target(169.254.169.254)',
			'read(/etc/shadow)',
			'read(~/.ssh/*)',
			'read(~/.aws/*)',
			'write(/etc/*)',
			'write(/usr/*)',
			'shell(rm -rf /*,dd,mkfs,env,printenv)',
		],
		'ask': [
			'target(*)',
			'shell(python,python3,bash,sh,exec,node,ruby,perl,gcc,g++,make,go,php,java,javac)',
			'read(*)',
			'write(*)',
		],
	}
	web_search: WebSearchConfig = WebSearchConfig()
	# SECURITY (SSRF): strict mode for the AI `fetch_url` tool — resolve the target host
	# locally and require every record to be a public IP, and re-validate the connected peer
	# IP (DNS-rebinding guard). Off by default for local CLI use (works without local DNS,
	# e.g. behind a proxy); enable on shared or server-side deployments. Off = only the
	# http/https scheme check. Env: SECATOR_ADDONS_AI_FETCH_URL_SSRF_PROTECTION.
	fetch_url_ssrf_protection: bool = False
	# Proxy for the AI's own outbound web calls ONLY (`fetch_url` + `web_search`), e.g.
	# http://proxy:3128 or socks5h://proxy:1080 (socks needs `pip install 'requests[socks]'`).
	# HTTP(S)_PROXY env vars are NOT used by fetch_url, so the proxy secator tasks see can't
	# change the AI's egress, and vice-versa. Env: SECATOR_ADDONS_AI_WEB_PROXY_URL.
	web_proxy_url: str = ''


class Providers(StrictModel):
	defaults: Dict[str, str] = {'cve': 'circl', 'exploit': 'exploitdb'}


class Kev(StrictModel):
	# CISA KEV catalog downloaded by `secator update`. Default: the mirror bundled on main, so the
	# startup update check can compare it by git blob sha. The nightly workflow sets the cisa.gov feed.
	url: str = 'https://raw.githubusercontent.com/freelabz/secator/main/secator/data/known_exploited_vulnerabilities.json'


class CveNames(StrictModel):
	# Readable CVE names dataset (https://github.com/freelabz/vulnamer), bundled with the
	# package and refreshed by `secator update`; names vulnerabilities whose name is a bare CVE id.
	# Not the copy on main (which can lag this release): the startup update check compares sizes, not shas.
	url: str = 'https://github.com/freelabz/vulnamer/releases/download/dataset/vuln_names.min.jsonl.gz'
	path: str = ''  # use only this TSV file; default: the bundled file, or <dirs.cves>/cve_names.tsv if larger


class DiscordAddon(StrictModel):
	webhook_url: Secret = ''
	bot_token: Secret = ''
	send_runner_updates: bool = True
	send_findings: bool = True
	finding_types: List[str] = ['vulnerability']
	min_severity: str = 'high'


class CeleryEventsAddon(StrictModel):
	run_end_task: str = ''
	queue: str = ''


class ApiAddon(StrictModel):
	url: str = 'https://app.secator.cloud/api'
	key: Secret = ''
	header_name: str = 'Bearer'
	force_ssl: bool = True
	timeout: int = 60
	retries: int = 3  # api driver + query backend retries on gateway errors (502/503/504) / connections not established
	retry_backoff: float = 1.0  # backoff factor (s): 1st retry immediate, retry N waits factor * 2^(N-1)
	org_id: Optional[int] = None  # Override org to query (admins only); defaults to the user's own org
	runner_create_endpoint: str = 'runners'
	runner_get_endpoint: str = 'runner/{runner_id}'
	runner_update_endpoint: str = 'runner/{runner_id}'
	finding_create_endpoint: str = 'findings'
	finding_update_endpoint: str = 'finding/{finding_id}'
	finding_search_endpoint: str = 'findings/_search'
	workspace_list_endpoint: str = 'workspaces'
	workspace_create_endpoint: str = 'workspaces'
	workspace_get_endpoint: str = 'workspace/{workspace_id}'
	workspace_delete_endpoint: str = 'workspace/{workspace_id}'
	runners_list_endpoint: str = 'runners/any'
	runner_delete_endpoint: str = 'runner/{runner_id}?type={runner_type}'


class Addons(StrictModel):
	gdrive: GoogleDriveAddon = GoogleDriveAddon()
	gcs: GoogleCloudStorageAddon = GoogleCloudStorageAddon()
	mongodb: MongodbAddon = MongodbAddon()
	sqlite: SqliteAddon = SqliteAddon()
	vulners: VulnersAddon = VulnersAddon()
	discord: DiscordAddon = DiscordAddon()
	celery_events: CeleryEventsAddon = CeleryEventsAddon()
	api: ApiAddon = ApiAddon()
	ai: AiAddon = AiAddon()


class SecatorConfig(StrictModel):
	debug: str = ''
	dirs: Directories = Directories()
	celery: Celery = Celery()
	cli: Cli = Cli()
	runners: Runners = Runners()
	http: HTTP = HTTP()
	tasks: Tasks = Tasks()
	workflows: Workflows = Workflows()
	scans: Scans = Scans()
	payloads: Payloads = Payloads()
	wordlists: Wordlists = Wordlists()
	profiles: Profiles = Profiles()
	drivers: Drivers = Drivers()
	workspaces: Workspace = Workspace()
	addons: Addons = Addons()
	security: Security = Security()
	providers: Providers = Providers()
	kev: Kev = Kev()
	cve_names: CveNames = CveNames()
	queries: Dict[str, str] = {}
	offline_mode: bool = False


SECRET_PATHS = frozenset(_schema_secret_paths(SecatorConfig))


class Config(DotMap):
	"""Config class.

	Examples:
	>>> config = Config.parse()  						   # get default config.
	>>> config = Config.parse({'dirs': {'data': '/tmp/'})  # get custom config (from dict).
	>>> config = Config.parse(path='/path/to/config.yml')  # get custom config (from YAML file).
	>>> config.print() 									   # print config without defaults.
	>>> config.print(partial=False)  					   # print full config.
	>>> config.set('addons.gdrive.enabled', False)         # set value in config.
	>>> config.save()									   # save config back to disk.
	"""

	_error = False

	def get(self, key=None, print=True, reveal=False):
		"""Retrieve a value from the configuration using a dotted path.

		Args:
			key (str | None): Dotted key path.
			print (bool): Print the resulting value.
			reveal (bool): Print secret values in clear instead of masking them. The returned value is never masked.

		Returns:
			Any: value at key.
		"""
		value = self
		if key:
			for part in key.split('.'):
				value = value[part]
		if value is None:
			if print:
				console.print(f'[bold red]Key {key} does not exist.[/]')
			return None
		if print:
			if key:
				yaml_str = Config.dump(DotMap({key: value}), partial=False, mask=not reveal)
			else:
				yaml_str = Config.dump(self, partial=False, mask=not reveal)
			Config.print_yaml(yaml_str)
		return value

	def set(self, key, value, set_partial=True, strategy=None):
		"""Set a value in the configuration using a dotted path.

		Args:
			key (str | None): Dotted key path.
			value (Any): Value.
			set_partial (bool): Set in partial config.
			strategy (str | None): Strategy for updating list/dict fields.
				None or 'replace': replace the value (default).
				'append': append value to existing list, or add key to existing dict.
				'remove': remove value from existing list, or remove key from existing dict.
		"""
		# Convert dotted key path to the corresponding uppercase key used in _keymap
		map_key = key.upper().replace('.', '_')

		# If key not found in keymap, check if parent path points to a dict field
		# (handles setting/removing keys in a dict, e.g. wordlists.defaults.mykey)
		if map_key not in self._keymap:
			parts = key.split('.')
			if len(parts) > 1:
				parent_parts = parts[:-1]
				dict_subkey = parts[-1]
				try:
					parent_value = self
					for part in parent_parts:
						parent_value = parent_value[part]
					if isinstance(parent_value, dict):
						return self._set_dict_key(parent_parts, dict_subkey, value, set_partial=set_partial, strategy=strategy)
				except (KeyError, TypeError):
					pass
			console.print(f'[bold red]Key "{key}" not found in config keymap[/].')
			return

		# Get existing value
		existing_value = self.get(key, print=False)

		# Traverse to the second last key to handle the setting correctly
		target = self
		partial = self._partial if set_partial else None  # never traversed otherwise: a DotMap creates what it is asked for
		for part in self._keymap[map_key][:-1]:
			target = target[part]
			if partial is not None:
				partial = partial[part]

		# Set the value on the final part of the path
		final_key = self._keymap[map_key][-1]

		# Apply strategy for list fields
		if strategy in ('append', 'remove') and isinstance(existing_value, list):
			item = value
			current = list(existing_value)
			if strategy == 'append':
				if item not in current:
					current.append(item)
			elif strategy == 'remove':
				if item in current:
					current.remove(item)
				else:
					console.print(f'[bold orange1]Value "{item}" not found in {key}[/].')
					return
			value = current
		elif value is not None:
			# Try to convert value to expected type
			try:
				if isinstance(existing_value, list):
					if isinstance(value, str) and value.startswith('[') and value.endswith(']'):
						# A JSON array (e.g. '["a", "b"]') parses as such; anything else falls back to
						# the bracketed comma-separated form below (e.g. '[a, b]').
						import json
						try:
							parsed = json.loads(value)
						except ValueError:
							parsed = None
						if isinstance(parsed, list):
							value = parsed
					if isinstance(value, str):
						if value.startswith('[') and value.endswith(']'):
							value = value[1:-1]
						if ',' in value:
							value = [c.strip() for c in value.split(',')]
						elif value:
							value = [value]
						else:
							value = []
				elif isinstance(existing_value, dict):
					if isinstance(value, str):
						if value.startswith('{') and value.endswith('}'):
							import json

							value = json.loads(value)
				elif isinstance(existing_value, bool):
					if isinstance(value, str):
						lowered = value.strip().lower()
						if lowered in TRUE_VALUES:
							value = True
						elif lowered in FALSE_VALUES:
							value = False
						# else: keep the raw string so validation rejects it
					elif isinstance(value, (int, float)):
						value = True if value == 1 else False
				elif isinstance(existing_value, int):
					value = int(value)
				elif isinstance(existing_value, float):
					value = float(value)
				elif isinstance(existing_value, Path):
					value = Path(value)
			except ValueError:
				pass

		# Validate profile names before setting
		if key in ('profiles.defaults',):
			profile_names = value if isinstance(value, list) else ([value] if value else [])
			if profile_names and not Config._validate_profile_names(profile_names):
				return

		if set_partial:
			if value is None or value == target[final_key]:
				if final_key in partial:
					del partial[final_key]
				return
			else:
				partial[final_key] = value
		target[final_key] = value
		if set_partial:
			self._sync_partial_dict_field(self._keymap[map_key])

	def _sync_partial_dict_field(self, path_parts):
		"""Make ``_partial``'s entry for the enclosing Dict field self-contained.

		A dynamic Dict field (e.g. ``addons.ai.permissions``, ``wordlists.defaults``) is
		replaced wholesale when the config reloads — pydantic does NOT deep-merge it with the
		schema default. So persisting only a changed sub-key would drop the field's OTHER keys
		on the next load (e.g. unsetting one ``permissions.deny`` item wiped ``permissions``
		``allow``/``ask``). Store the whole field so the saved override is self-contained.

		The field is rebuilt from the schema DEFAULT overlaid with the user's accumulated
		``_partial`` edits — NOT the live config, which has env overrides applied. Baking an
		env value (e.g. ``SECATOR_ADDONS_AI_PERMISSIONS_DENY=''``) into the saved file would
		persist it permanently, so removing the env var could never restore the default.
		"""
		import copy
		field_path = None
		for i in range(len(path_parts), 0, -1):
			if Config._is_dynamic_dict_path(path_parts[:i]):
				field_path = path_parts[:i]
				break
		if not field_path:
			return

		def _descend(root):
			node = root
			for part in field_path:
				if not isinstance(node, MutableMapping) or part not in node:
					return {}
				node = node[part]
			return node.toDict() if hasattr(node, 'toDict') else dict(node)

		# schema default (no file/env overrides) overlaid with the user's explicit edits
		default_cfg = Config.load(SecatorConfig, {}, print_errors=False)
		default_field = _descend(default_cfg) if default_cfg is not None else {}
		partial_field = _descend(self._partial)
		full = {**copy.deepcopy(default_field), **copy.deepcopy(partial_field)}

		partial = self._partial
		for part in field_path[:-1]:
			partial = partial[part]
		partial[field_path[-1]] = full

	def _set_dict_key(self, parent_parts, subkey, value, set_partial=True, strategy=None):
		"""Set or remove a key within a dict config field.

		Args:
			parent_parts (list[str]): Path components to the dict field (e.g. ['wordlists', 'defaults']).
			subkey (str | None): Key within the dict to set/remove.
			value (Any): Value to set, or item to remove when strategy='remove'.
			set_partial (bool): Set in partial config.
			strategy (str | None): 'remove' to delete the subkey or remove a list item;
				'append' to append to an existing list value; None to replace.
		"""
		# Navigate to the dict
		existing_dict = self
		for part in parent_parts:
			existing_dict = existing_dict[part]

		if not isinstance(existing_dict, dict):
			console.print(f'[bold red]Path "{".".join(parent_parts)}" is not a dict field[/].')
			return

		updated = dict(existing_dict)
		parent_path = '.'.join(parent_parts)

		if strategy == 'remove':
			if subkey and subkey in updated:
				existing_val = updated[subkey]
				if isinstance(existing_val, list) and value is not None:
					# Remove item from list rather than deleting the key
					if value in existing_val:
						updated[subkey] = [v for v in existing_val if v != value]
					else:
						console.print(f'[bold orange1]Value "{value}" not found in {parent_path}.{subkey}[/].')
						return
				else:
					del updated[subkey]
			elif subkey:
				console.print(f'[bold orange1]Key "{subkey}" not found in {parent_path}[/].')
				return
		elif strategy == 'append':
			if subkey:
				existing_val = updated.get(subkey, [])
				parsed = Config._parse_new_value(value)
				items = parsed if isinstance(parsed, list) else [parsed]
				if isinstance(existing_val, list):
					new_list = list(existing_val)
					for item in items:
						if item not in new_list:
							new_list.append(item)
					updated[subkey] = new_list
				else:
					updated[subkey] = Config._parse_new_value(value)
			elif isinstance(value, dict):
				updated.update(value)
		else:
			if subkey:
				# `queries.*` values are raw query-expression strings (Dict[str, str]). A query
				# like `severity in [high, critical]` must NOT be comma-split / bracket-parsed
				# into a list by _parse_new_value, or it fails Dict[str, str] validation and the
				# save is rejected (issue #1340). Store the expression verbatim.
				if parent_path == 'queries' and isinstance(value, str):
					new_val = value
				else:
					new_val = Config._parse_new_value(value)
					# For workspaces.profiles, always coerce single strings to list
					if parent_path == 'workspaces.profiles' and isinstance(new_val, str):
						new_val = [new_val]
				updated[subkey] = new_val
			elif isinstance(value, dict):
				updated.update(value)

		# Validate profile names when setting workspaces.profiles values
		if parent_path == 'workspaces.profiles' and subkey and subkey in updated and strategy != 'remove':
			new_val = updated[subkey]
			if new_val:
				profile_names = new_val if isinstance(new_val, list) else [new_val]
				if not Config._validate_profile_names(profile_names):
					return

		# Traverse to the parent of the dict to set the updated value
		target = self
		partial = self._partial
		for part in parent_parts[:-1]:
			target = target[part]
			partial = partial[part]
		dict_key = parent_parts[-1]

		if set_partial:
			partial[dict_key] = updated
		target[dict_key] = updated
		if set_partial:
			self._sync_partial_dict_field(parent_parts + ([subkey] if subkey else []))

	def unset(self, key, value=None, set_partial=True):
		"""Unset a value in the configuration using a dotted path.

		Args:
			key (str): Dotted key path.
			value (Any | None): If provided and the field is a list, remove this item from the list.
				If the field is a dict, this is ignored (use the key to specify the dict subkey to remove).
			set_partial (bool): Set in partial config.
		"""
		if value is not None:
			# Remove item from list
			self.set(key, value, set_partial=set_partial, strategy='remove')
			return

		# Check if key points to a dict subkey that should be removed
		map_key = key.upper().replace('.', '_')
		if map_key not in self._keymap:
			parts = key.split('.')
			if len(parts) > 1:
				parent_parts = parts[:-1]
				dict_subkey = parts[-1]
				try:
					parent_value = self
					for part in parent_parts:
						parent_value = parent_value[part]
					if isinstance(parent_value, dict):
						self._set_dict_key(parent_parts, dict_subkey, None, set_partial=set_partial, strategy='remove')
						return
				except (KeyError, TypeError):
					pass
			console.print(f'[bold red]Key "{key}" not found in config keymap[/].')
			return

		self.set(key, None, set_partial=set_partial)

	def save(self, target_path: Path = None, partial=True):
		"""Save config as YAML on disk.

		Args:
			target_path (Path | None): If passed, saves the config to this path.
			partial (bool): Save partial config.
		"""
		if not target_path:
			if not self._path:
				return
			target_path = self._path
		with target_path.open('w') as f:
			f.write(Config.dump(self, partial=partial))
		self._path = target_path

	def print(self, partial=True, reveal=False):
		"""Print config.

		Args:
			partial (bool): Print partial config only.
			reveal (bool): Print secret values in clear instead of masking them.
		"""
		yaml_str = self.dump(self, partial=partial, mask=not reveal)
		yaml_str = f'# {self._path}\n\n{yaml_str}' if self._path and partial else yaml_str
		Config.print_yaml(yaml_str)

	@staticmethod
	def parse(data: dict = {}, path: Path = None, print_errors: bool = True):
		"""Parse config.

		Args:
			data (dict): Config data.
			path (Path | None): Path to YAML config.
			print_errors (bool): Print validation errors to console.

		Returns:
			Config: instance of Config object.
			None: if the config was not loaded properly or there are validation errors.
		"""
		# Load YAML file
		if path:
			data = Config.read_yaml(path)

		# Backwards compatibility: migrate 'workspace' key to 'workspaces'
		migrated = False
		if 'workspace' in data and 'workspaces' not in data:
			data['workspaces'] = data.pop('workspace')
			if path:
				console.print(f'[bold orange1]Migrating config key "workspace" to "workspaces" in {path}[/]')
			migrated = True

		# Backwards compatibility: migrate 'workspaces.default' to 'workspaces.current'
		ws_data = data.get('workspaces')
		if isinstance(ws_data, dict) and 'default' in ws_data and 'current' not in ws_data:
			data['workspaces']['current'] = data['workspaces'].pop('default')
			if path:
				console.print(f'[bold orange1]Migrating config key "workspaces.default" to "workspaces.current" in {path}[/]')
			migrated = True

		# Deprecated keys: accept and ignore them
		_drop_deprecated_keys(data)

		# Deprecated: 'workspaces.routes' was removed; accept and ignore it
		if isinstance(ws_data, dict) and ws_data.pop('routes', None):
			_warn_routes_deprecated()

		if migrated and path:
			try:
				with path.open('w') as f:
					f.write(yaml.dump({k: v for k, v in data.items() if not k.startswith('_')}, sort_keys=False))
			except Exception as e:
				console.print(f'[bold red]Failed to save migrated config: {e}[/]')

		# Load data
		config = Config.load(SecatorConfig, data, print_errors=print_errors)
		valid = config is not None
		if not valid:
			return None

		# Set extras
		config.set_extras(data, path)

		# Override config values with environment variables
		config.apply_env_overrides(print_errors=print_errors)

		# Default result backend, computed after env overrides so SECATOR_DIRS_CELERY_RESULTS applies
		if not config.celery.result_backend:
			config.celery.result_backend = f'file://{config.dirs.celery_results}'

		# Validate config
		config.validate(print_errors=print_errors)

		return config

	def validate(self, print_errors=True):
		"""Validate config."""
		return Config.load(SecatorConfig, data=self._partial.toDict(), print_errors=print_errors)

	def set_extras(self, original_data, original_path):
		"""Set extra useful values in config.

		Args:
			original_data (data): Original dict data.
			original_path (pathlib.Path): Original YAML path.
			valid (bool): Boolean indicating if config is valid or not.
		"""
		self._path = original_path
		self._partial = Config(original_data)
		self._keymap = Config.build_key_map(self)

	@staticmethod
	def load(schema, data: dict = {}, print_errors=True):
		"""Validate a config using Pydantic.

		Args:
			schema (pydantic.Schema): Pydantic schema.
			data (dict): Input data.
			print_errors (bool): Print validation errors.

		Returns:
			Config|None: instance of Config object or None if invalid.
		"""
		try:
			return Config(schema(**data).model_dump())
		except ValidationError as e:
			if print_errors:
				error_str = str(e).replace('\n', '\n  ')
				console.print(f'[bold red]:x: {error_str}')
			return None

	@staticmethod
	def read_yaml(yaml_path):
		"""Read YAML from path.

		Args:
			yaml_path (Path): path to yaml config.

		Returns:
			dict: Loaded data.
		"""
		if not yaml_path.exists():
			console.print(f'[bold red]Config not found: {yaml_path}.[/]')
			return {}
		try:
			with yaml_path.open('r') as f:
				data = yaml.load(f.read(), Loader=yaml.Loader)
				return data or {}
		except yaml.YAMLError as e:
			console.print(f'[bold red]:x: Error loading {yaml_path} {str(e)}')
			return {}

	@staticmethod
	def print_yaml(string):
		"""Print YAML string using rich.

		Args:
			string (str): YAML string.
		"""
		from secator.utils import render_yaml
		console_stdout.print(render_yaml(string))

	@staticmethod
	def dump(config, partial=True, mask=False):
		"""Safe dump config as yaml:
		- `Path`, `PosixPath` and `WindowsPath` objects are translated to strings.
		- Home directory in paths is replaced with the tilde '~'.
		- Secret values are masked when `mask` is set (for display; never when saving to disk).

		Args:
			config (Config | DotMap): Config to dump. A DotMap may hold a single dotted key, e.g. {'addons.ai': ...}.
			partial (bool): Dump the user (partial) config only.
			mask (bool): Mask secret values.

		Returns:
			str: YAML dump.
		"""
		import yaml
		from pathlib import Path, PosixPath, WindowsPath

		# Get home dir
		home = str(Path.home())

		# Custom dumper to add line breaks between items and a path representer to translate paths to strings
		class LineBreakDumper(yaml.SafeDumper):
			def write_line_break(self, data=None):
				super().write_line_break(data)
				if len(self.indents) == 1:
					super().write_line_break()

		def posix_path_representer(dumper, data):
			path = str(data)
			if path.startswith(home):
				path = path.replace(home, '~')
			return dumper.represent_scalar('tag:yaml.org,2002:str', path)

		LineBreakDumper.add_representer(str, posix_path_representer)
		LineBreakDumper.add_representer(Path, posix_path_representer)
		LineBreakDumper.add_representer(PosixPath, posix_path_representer)
		LineBreakDumper.add_representer(WindowsPath, posix_path_representer)

		# Get data dict
		data = config.toDict()

		# HACK: Replace home dir in result_backend
		if isinstance(config, Config):
			data['celery']['result_backend'] = data['celery']['result_backend'].replace(home, '~')
			del data['_path']
			if partial:
				data = data['_partial']
			else:
				del data['_partial']

		data = {k: v for k, v in data.items() if not k.startswith('_')}
		if mask:
			data = mask_secrets(data)
		return yaml.dump(data, Dumper=LineBreakDumper, sort_keys=False)

	@staticmethod
	def _parse_new_value(value):
		"""Try to parse a string value into a structured type (int, float, bool, list, or dict)."""
		if not isinstance(value, str):
			return value
		if (value.startswith('{') and value.endswith('}')) or (value.startswith('[') and value.endswith(']')):
			try:
				import json

				return json.loads(value)
			except Exception:
				pass
		if ',' in value:
			return [v.strip() for v in value.split(',')]
		try:
			return int(value)
		except ValueError:
			pass
		try:
			return float(value)
		except ValueError:
			pass
		if value.lower() in ('true', 'false'):
			return value.lower() == 'true'
		return value

	@staticmethod
	def _validate_profile_names(profile_names):
		"""Validate that all profile names exist. Returns True if all valid or validation cannot run."""
		try:
			from secator.loader import get_configs_by_type

			available = [p.name for p in get_configs_by_type('profile')]
			invalid = [p for p in profile_names if p not in available]
			if invalid:
				console.print(f'[bold red]Invalid profile names: {", ".join(invalid)}[/]')
				return False
		except Exception as e:
			import logging

			logging.debug('Profile validation skipped due to exception', exc_info=e)
		return True

	@staticmethod
	def build_key_map(config, base_path=[]):
		key_map = {}
		for key, value in config.items():
			if key.startswith('_'):  # ignore
				continue
			current_path = base_path + [key]
			map_key = '_'.join(current_path).upper()
			if isinstance(value, MutableMapping) and not isinstance(value, str):
				key_map[map_key] = current_path  # include dict itself so sub-keys can be set
				key_map.update(Config.build_key_map(value, current_path))
			else:
				key_map[map_key] = current_path
		return key_map

	def apply_env_overrides(self, print_errors=True):
		"""Override config values from environment variables.

		A variable ``SECATOR_<UPPERCASED_DOTTED_KEY>`` overrides the matching config key (dots replaced
		by underscores), e.g. ``SECATOR_CELERY_BROKER_URL``. Dynamic dict keys are also supported, e.g.
		``SECATOR_TASKS_OVERRIDES_NMAP_MAX_TIMEOUT=500`` maps to ``tasks.overrides.nmap.max_timeout``, and
		``SECATOR_WORKFLOWS_OVERRIDES_HOST_RECON_DISABLED=1`` to ``workflows.overrides.host_recon.disabled``.
		A field of a dict of models is set the same way, e.g. ``SECATOR_ADDONS_AI_PROVIDERS_WORK_AUTH=oauth2``
		maps to ``addons.ai.providers.work.auth`` (the entry is created with the model defaults if needed).
		Variables apply in name order, so a whole-dict value (``SECATOR_ADDONS_AI_PROVIDERS='{...}'``) comes
		before the per-field ones that refine it.
		"""
		prefix = 'SECATOR_'
		for var in sorted(os.environ):
			if not var.startswith(prefix) or var in NON_CONFIG_ENV_VARS:
				continue
			if var in DEPRECATED_ENV_VARS:
				if print_errors:
					_warn_deprecated_key(DEPRECATED_ENV_VARS[var], source=var)
				continue
			key = var[len(prefix):]  # remove prefix
			path = self._resolve_env_key(key)
			if path is None:
				# Unknown / invalid override key: skip it (don't let one bad env var break the config).
				if print_errors:
					console.print(f'[bold orange1]{var} (unknown config key, ignored)[/]')
				continue
			parts = path.split('.')
			snapshot, keymap = copy.deepcopy(self[parts[0]]), self._keymap
			model = Config._dict_value_model(parts[:-2])
			if model:
				# A field of a dict-of-models entry (e.g. addons.ai.providers.<id>.auth): an entry the config
				# does not have (e.g. a provider set only through env vars) starts from the model defaults, and
				# its fields are keyed, so the field is set with the same coercion as for an entry from the file.
				entries = self
				for part in parts[:-2]:
					entries = entries[part]
				entry = entries.setdefault(parts[-2], DotMap(model().model_dump()))
				self._keymap = {**keymap, **Config.build_key_map(entry, parts[:-1])}
			self.set(path, os.environ[var], set_partial=False)
			# Validate the overridden config with the schema: an invalid value (e.g. a non-integer for an
			# int key, a non-JSON value for a dict key) is rejected, and a valid one is stored with the
			# schema's coercion applied (e.g. '5' -> 5 for an int key, '~' expanded for a directory).
			try:
				validated = Config.load(SecatorConfig, self._values(), print_errors=False)
			except (RuntimeError, TypeError, ValueError):  # e.g. Path.expanduser() on '~unknown_user'
				validated = None
			if validated is None:
				self[parts[0]], self._keymap = snapshot, keymap
				if print_errors:
					console.print(f'[bold red]{var} (override failed, ignored)[/]')
				continue
			target, source = self, validated
			for part in parts[:-1]:
				target, source = target[part], source[part]
			target[parts[-1]] = source[parts[-1]]

	def _values(self):
		"""Return the config values as a plain dict, without the internal (underscored) attributes."""
		return {k: v for k, v in self.toDict().items() if not k.startswith('_')}

	def _resolve_env_key(self, key):
		"""Resolve an env var key (``SECATOR_`` prefix already stripped) to a dotted config path.

		Returns the dotted path for a direct keymap hit, or for a dynamic key nested inside a dict
		field (e.g. ``TASKS_OVERRIDES_NMAP_MAX_TIMEOUT`` -> ``tasks.overrides.nmap.max_timeout``).
		Returns None when the key does not map to a known config field.

		Args:
			key (str): Env var name with the ``SECATOR_`` prefix removed.

		Returns:
			str | None: Dotted config path, or None.
		"""
		# Direct keymap hit (also covers dynamic keys already present in the loaded config)
		if key in self._keymap:
			return '.'.join(k.lower() for k in self._keymap[key])

		# Otherwise, find the longest keymap prefix that resolves to a *dynamic* dict field (one typed
		# as a Dict in the schema, e.g. tasks.overrides / wordlists.defaults), then resolve the
		# remaining dynamic segments under it. Typed sub-models (e.g. addons, celery) are dicts at
		# runtime too, but have a fixed schema (extra='forbid'): an unknown sub-key there is invalid
		# and must be skipped, not written (else it would clobber the typed model with a plain dict).
		best = None
		for map_key, path_parts in self._keymap.items():
			if not key.startswith(map_key + '_'):
				continue
			if not Config._is_dynamic_dict_path(path_parts):
				continue
			if best is None or len(map_key) > len(best[0]):
				best = (map_key, path_parts)
		if best is None:
			return None

		map_key, path_parts = best
		remainder = key[len(map_key) + 1:].lower()  # e.g. 'nmap_max_timeout'
		dotted_prefix = '.'.join(p.lower() for p in path_parts)

		# tasks / workflows / scans.overrides map a name -> {attr: value}. The name may itself contain
		# underscores (e.g. search_vulns, host_recon), so disambiguate it against the known names.
		if dotted_prefix in ('tasks.overrides', 'workflows.overrides', 'scans.overrides'):
			name = Config._match_task_name(remainder, dotted_prefix.split('.')[0])
			if not name or remainder == name:
				return None
			attr = remainder[len(name) + 1:]
			return f'{dotted_prefix}.{name}.{attr}'

		# A dict of models (e.g. addons.ai.providers) maps an id -> {field: value}: the field is the longest
		# model field ending the remainder (api_key_env, not api_key), the id is the rest (it may hold '_').
		model = Config._dict_value_model(path_parts)
		if model:
			fields = [f for f in model.model_fields if remainder.endswith('_' + f)]
			if not fields:
				return None
			field = max(fields, key=len)
			return f'{dotted_prefix}.{remainder[:-len(field) - 1]}.{field}'

		# Generic single-level dynamic dict (e.g. wordlists.defaults): the remainder is the leaf key.
		return f'{dotted_prefix}.{remainder}'

	@staticmethod
	def _is_dynamic_dict_path(path_parts):
		"""Return True if a config path points to a dynamic ``Dict`` field in the schema.

		Walks the ``SecatorConfig`` field annotations along ``path_parts``. A path resolves to a
		dynamic dict (arbitrary keys allowed, e.g. ``tasks.overrides`` / ``wordlists.defaults``) when
		its annotation is a typing ``Dict``; it resolves to a typed sub-model (fixed schema, e.g.
		``addons``) when its annotation is a ``BaseModel`` subclass. Unknown keys are not dynamic.

		Args:
			path_parts (list[str]): Dotted config path components (e.g. ['tasks', 'overrides']).

		Returns:
			bool: True if the path is a dynamic ``Dict`` field.
		"""
		import typing
		model = SecatorConfig
		annotation = None
		for part in path_parts:
			fields = getattr(model, 'model_fields', None)
			if not fields or part not in fields:
				return False
			annotation = fields[part].annotation
			if isinstance(annotation, type) and issubclass(annotation, BaseModel):
				model = annotation
			else:
				model = None  # leaf or container; no further sub-models to walk
		return typing.get_origin(annotation) is dict

	@staticmethod
	def _dict_value_model(path_parts):
		"""Return the value model of a ``Dict[str, <BaseModel>]`` config field, else None.

		Args:
			path_parts (list[str]): Dotted config path components (e.g. ['addons', 'ai', 'providers']).

		Returns:
			type[BaseModel] | None: The model of the dict values (e.g. ``AiProvider``).
		"""
		import typing
		if not Config._is_dynamic_dict_path(path_parts):
			return None
		annotation = SecatorConfig
		for part in path_parts:
			annotation = annotation.model_fields[part].annotation
		model = typing.get_args(annotation)[-1]
		return model if isinstance(model, type) and issubclass(model, BaseModel) else None

	@staticmethod
	def _match_task_name(remainder, section='tasks'):
		"""Return the longest task (or workflow / scan) name that prefixes an underscored remainder, else None.

		Task names are read from the ``secator/tasks`` package directory (filenames match task class
		names by convention), workflow and scan names from ``secator/configs/<section>``, avoiding any
		imports at config-load time.

		Args:
			remainder (str): Lowercased underscored remainder, e.g. 'search_vulns_input_chunk_size'.
			section (str): 'tasks', 'workflows' or 'scans'.

		Returns:
			str | None: Matching name, e.g. 'search_vulns'.
		"""
		root = Path(__file__).parent
		folder, pattern = (root / 'tasks', '*.py') if section == 'tasks' else (root / 'configs' / section, '*.yaml')
		if not folder.is_dir():
			return None
		candidates = [
			f.stem for f in (folder.glob if section == 'tasks' else folder.rglob)(pattern)
			if not f.stem.startswith('_') and (remainder == f.stem or remainder.startswith(f.stem + '_'))
		]
		return max(candidates, key=len) if candidates else None


def download_files(data: dict, target_folder: Path, offline_mode: bool, type: str):
	"""Download remote files to target folder, clone git repos, or symlink local files.

	Args:
		data (dict): Dict of name to url or local path prefixed with 'git+' for Git repos.
		target_folder (Path): Target folder for storing files or repos.
		type (str): Type of files to handle.
		offline_mode (bool): Offline mode.
	"""
	for name, url_or_path in data.items():
		target_path = download_file(url_or_path, target_folder, offline_mode, type, name=name)
		if target_path:
			data[name] = target_path


def download_file(url_or_path, target_folder: Path, offline_mode: bool, type: str, name: str = None):
	"""Download remote file to target folder, clone git repos, or symlink local files.

	Args:
		data (dict): Dict of name to url or local path prefixed with 'git+' for Git repos.
		target_folder (Path): Target folder for storing files or repos.
		offline_mode (bool): Offline mode.
		type (str): Type of files to handle.
		name (str, Optional): Name of object.

	Returns:
		path (Path): Path to downloaded file / folder.
	"""
	from secator.output_types import Info, Error

	if url_or_path.startswith('git+'):
		# Clone Git repository
		git_url = url_or_path[4:]  # remove 'git+' prefix
		repo_name = git_url.split('/')[-1]
		if repo_name.endswith('.git'):
			repo_name = repo_name[:-4]
		target_path = target_folder / repo_name
		if not target_path.exists():
			console.print(repr(Info(message=f'[bold turquoise4]Cloning git {type} [bold magenta]{repo_name}[/] ...[/] ')), highlight=False, end='')  # noqa: E501
			if offline_mode:
				console.print('[bold orange1]skipped [dim][offline[/].[/]')
				return
			try:
				call(['git', 'clone', git_url, str(target_path)], stderr=DEVNULL, stdout=DEVNULL)
				console.print('[bold green]ok.[/]')
			except Exception as e:
				error = Error.from_exception(e)
				console.print(f'[bold red]failed ({str(e)}).[/]')
				console.print(error)
		return target_path.resolve()
	elif Path(url_or_path).exists():
		# Move local file to target folder
		local_path = Path(url_or_path)
		target_path = target_folder / local_path.name
		if not name:
			name = url_or_path.split('/')[-1]
		try:
			local_path.resolve().relative_to(CONFIG.dirs.data.resolve())
		except ValueError:
			if not CONFIG.security.allow_local_file_access:
				console.print(Error(message=f'File {local_path.resolve()} is not in {CONFIG.dirs.data} and security.allow_local_file_access is disabled.'))  # noqa: E501
				return None
			from secator.output_types import Info

			console.print(repr(Info(message=f'[bold turquoise4]Copying {type} [bold magenta]{name}[/] to {target_folder} ...[/] ')), highlight=False, end='')  # noqa: E501
			shutil.copyfile(local_path, target_folder / name)
			target_path = target_folder / local_path.name
			console.print('[bold green]ok.[/]')
		return target_path.resolve()
	elif validators.url(url_or_path):
		# Download file from URL
		ext = url_or_path.split('.')[-1]
		if not name:  # prefixed with a hash of the URL: URLs ending alike must not share a cache file
			name = f"{hashlib.sha256(url_or_path.encode()).hexdigest()[:12]}_{url_or_path.split('/')[-1]}"
		filename = f'{name}.{ext}' if not name.endswith(ext) else name
		target_path = target_folder / filename
		try:
			if offline_mode:
				return
			if target_path.exists():
				return target_path.resolve()
			console.print(repr(Info(message=f'[bold turquoise4]Downloading {type} [bold magenta]{filename}[/] ...[/] ')), highlight=False, end='')  # noqa: E501
			with fetch(url_or_path, session=get_session(), timeout=3) as resp:
				resp.raise_for_status()
				content = resp.content
			with open(target_path, 'wb') as f:
				f.write(content)
			console.print('[bold green]ok.[/]')
		except (requests.RequestException, ValueError) as e:
			console.print(f'[bold red]failed ({str(e)}).[/]')
			return
		return target_path.resolve()
	else:
		console.print(Error(message=f'Invalid {type} [bold magenta]{url_or_path}[/]: not a valid git repository, URL or local path.'))  # noqa: E501
		return None


# Load default_config
default_config = Config.parse(print_errors=False)

# Load user config
data_root = default_config.dirs.data
config_path = data_root / 'config.yml'
if not config_path.exists():
	if not data_root.exists():
		console.print(f'[bold turquoise4]Creating directory [bold magenta]{data_root}[/] ... [/]', end='')
		data_root.mkdir(parents=False)
		console.print('[bold green]ok.[/]')
	console.print(f'[bold turquoise4]Creating user conf [bold magenta]{config_path}[/]... [/]', end='')
	config_path.touch()
	console.print('[bold green]ok.[/]')
CONFIG = Config.parse(path=config_path)

# Fallback to default if invalid user config
if not CONFIG:
	console.print(f'[bold orange1]Invalid user config {config_path}. Falling back to default config.')
	CONFIG = default_config

# Create directories if they don't exist already
for name, dir in CONFIG.dirs.items():
	if not dir.exists():
		console.print(f'[bold turquoise4]Creating directory [bold magenta]{dir}[/] ... [/]', end='')
		dir.mkdir(parents=True)
		console.print('[bold green]ok.[/]')

# Download wordlists and payloads
# download_files(CONFIG.wordlists.templates, CONFIG.dirs.wordlists, CONFIG.offline_mode, 'wordlist')
# download_files(CONFIG.payloads.templates, CONFIG.dirs.payloads, CONFIG.offline_mode, 'payload')

# Print config
if 'config' in CONFIG.debug:
	CONFIG.print()
