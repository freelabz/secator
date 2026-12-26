from secator.config import CONFIG
from secator.decorators import task
from secator.definitions import (CONTENT_TYPE, DATA, DELAY, DEPTH, FILTER_CODES,
							   FILTER_REGEX, FILTER_SIZE, FILTER_WORDS,
							   FOLLOW_REDIRECT, HEADER, LINES, MATCH_CODES,
							   MATCH_REGEX, MATCH_SIZE, MATCH_WORDS, METHOD,
							   OPT_NOT_SUPPORTED, OPT_PIPE_INPUT, PROXY,
							   RATE_LIMIT, RETRIES, STATUS_CODE,
							   THREADS, TIMEOUT, USER_AGENT, WORDLIST, WORDS, URL, REPLAY_PROXY, HOST, HOST_PORT, IP)
from secator.output_types import Url, Info
from secator.serializers import JSONSerializer
from secator.tasks._categories import HttpFuzzer


@task()
class feroxbuster(HttpFuzzer):
	"""Simple, fast, recursive content discovery tool written in Rust"""
	cmd = 'feroxbuster --no-state'
	input_types = [URL, HOST, HOST_PORT, IP]
	output_types = [Url]
	tags = ['url', 'fuzz']
	input_flag = '--url'
	input_chunk_size = 1
	file_flag = OPT_PIPE_INPUT
	json_flag = '--silent --json'
	opt_prefix = '--'
	opts = {
		'auto_bail': {'is_flag': True, 'default': False, 'help': 'Automatically bail out when too many errors occur'},
		'auto_tune': {'is_flag': True, 'default': True, 'help': 'Automatically lower scan rate when too many errors'},
		'extract_links': {'is_flag': True, 'default': False, 'help': 'Extract links from response body'},
		'collect_backups': {'is_flag': True, 'default': False, 'help': 'Request likely backup exts for urls'},
		'collect_extensions': {'is_flag': True, 'default': False, 'help': 'Discover exts and add to --extensions'},
		'collect_words': {'is_flag': True, 'default': False, 'help': 'Discover important words and add to wordlist'},
	}
	opt_key_map = {
		HEADER: 'headers',
		DATA: 'data',
		DELAY: OPT_NOT_SUPPORTED,
		DEPTH: 'depth',
		FILTER_CODES: 'filter-status',
		FILTER_REGEX: 'filter-regex',
		FILTER_SIZE: 'filter-size',
		FILTER_WORDS: 'filter-words',
		FOLLOW_REDIRECT: 'redirects',
		MATCH_CODES: 'status-codes',
		MATCH_REGEX: OPT_NOT_SUPPORTED,
		MATCH_SIZE: OPT_NOT_SUPPORTED,
		MATCH_WORDS: OPT_NOT_SUPPORTED,
		METHOD: 'methods',
		PROXY: 'proxy',
		RATE_LIMIT: 'rate-limit',
		RETRIES: OPT_NOT_SUPPORTED,
		THREADS: 'threads',
		TIMEOUT: 'timeout',
		USER_AGENT: 'user-agent',
		WORDLIST: 'wordlist',
		REPLAY_PROXY: 'replay-proxy',
		'request_headers': 'headers',
		'auto_tune': 'auto-tune',
	}
	item_loaders = [JSONSerializer()]
	output_map = {
		Url: {
			STATUS_CODE: 'status',
			CONTENT_TYPE: lambda x: x['headers'].get('content-type'),
			LINES: 'line_count',
			WORDS: 'word_count'
		}
	}
	install_cmd_pre = {
		'*': ['curl', 'bash']
	}
	install_version = 'v2.11.0'
	# Download to a file instead of piping to bash, so that an HTTP error page is retried, never executed.
	# Shell loop because curl < 7.71 has no --retry-all-errors.
	install_cmd = (
		'cd /tmp && script=$(mktemp) && trap \'rm -f "$script"\' EXIT && n=1 && '
		'until curl -sSfL -o "$script" https://raw.githubusercontent.com/epi052/feroxbuster/master/install-nix.sh; '
		'do [ "$n" -lt 5 ] || exit 1; sleep "$n"; n=$((n+1)); done && '
		f'bash "$script" "{CONFIG.dirs.bin}"'
	)
	github_handle = 'epi052/feroxbuster'
	proxychains = False
	proxy_socks5 = True
	proxy_http = True

	@staticmethod
	def on_cmd(self):
		rate_limit = self.get_opt_value('rate_limit')
		auto_tune = self.get_opt_value('auto_tune')
		proxy = self.get_opt_value('proxy')
		rproxy = self.get_opt_value('replay_proxy')
		if (proxy and proxy.startswith('http://')) or (rproxy and rproxy.startswith('http://')):
			self.cmd += ' --insecure'
		if rate_limit is not None and auto_tune:
			self.add_result(Info(message='Disabling auto-tune since it conflicts with rate-limit'))
			self.cmd = self.cmd.replace('--auto-tune', '')
		return self.cmd

	@staticmethod
	def on_start(self):
		if self.inputs_path:
			self.cmd += ' --stdin'

	@staticmethod
	def validate_item(self, item):
		if isinstance(item, dict):
			return item['type'] == 'response'
		return True

	@staticmethod
	def on_json_loaded(self, item):
		yield Url(
			url=item['url'],
			method=item['method'],
			status_code=item['status'],
			time=item['timestamp'],
			response_headers=item['headers'],
			request_headers=self.get_opt_value('header', preprocess=True),
			confidence='low',
			tags=['fuzz']
		)
