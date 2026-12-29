import os
import shlex
from urllib.parse import urlparse, urlunparse

from secator.config import CONFIG
from secator.decorators import task
from secator.definitions import (
	DELAY, DEPTH, FILTER_CODES, FILTER_REGEX, FILTER_SIZE, FILTER_WORDS, FOLLOW_REDIRECT, HEADER, HOST, HOST_PORT, IP,
	MATCH_CODES, MATCH_REGEX, MATCH_SIZE, MATCH_WORDS, METHOD, OPT_NOT_SUPPORTED, PROXY, RATE_LIMIT, RETRIES, THREADS,
	TIMEOUT, URL, USER_AGENT
)  # fmt: off
from secator.output_types import Tag, Technology, Url
from secator.serializers import JSONSerializer
from secator.tasks._categories import CHROMIUM_DEPS_APT, HttpCrawler, apply_system_browser

EXCLUDED_PARAMS = ['v']


@task()
class katana(HttpCrawler):
	"""Next-generation crawling and spidering framework."""

	cmd = 'katana'
	input_types = [URL, HOST, HOST_PORT, IP]
	output_types = [Url, Tag, Technology]
	tags = ['url', 'crawl']
	file_flag = '-list'
	input_flag = '-u'
	json_flag = '-jsonl'
	opts = {
		'headless': {'is_flag': True, 'short': 'hl', 'help': 'Headless mode'},
		'system_chrome': {'is_flag': True, 'short': 'sc', 'help': 'Use local installed chrome browser'},
		'form_extraction': {'is_flag': True, 'short': 'fx', 'help': 'Detect forms'},
		'store_responses': {'is_flag': True, 'short': 'sr', 'default': CONFIG.http.store_responses, 'help': 'Store responses'},  # noqa: E501
		'form_fill': {'is_flag': True, 'short': 'ff', 'help': 'Enable form filling'},
		'js_crawl': {'is_flag': True, 'short': 'jc', 'default': False, 'help': 'Enable endpoint parsing / crawling in javascript file'},  # noqa: E501
		'jsluice': {'is_flag': True, 'short': 'jsl', 'default': False, 'help': 'Enable jsluice parsing in javascript file (memory intensive)'},  # noqa: E501
		'known_files': {'type': str, 'short': 'kf', 'default': 'all', 'help': 'Enable crawling of known files (all, robotstxt, sitemapxml)'},  # noqa: E501
		'omit_raw': {'is_flag': True, 'short': 'or', 'default': True, 'help': 'Omit raw requests/responses from jsonl output'},  # noqa: E501
		'omit_body': {'is_flag': True, 'short': 'ob', 'default': True, 'help': 'Omit response body from jsonl output'},
		'no_sandbox': {'is_flag': True, 'short': 'ns', 'default': False, 'help': 'Disable sandboxing'},
		# katana's own default is 'rdn' (the registrable domain), so crawling scanme.example.com would
		# also crawl example.com and every subdomain it links to. Stay on the target host by default.
		'field_scope': {'type': str, 'short': 'fsc', 'default': 'fqdn', 'help': 'Crawl scope: fqdn (target host only), rdn (target registrable domain), dn (domain name keyword), or a regex'},  # noqa: E501
	}
	opt_key_map = {
		HEADER: 'headers',
		DELAY: 'delay',
		DEPTH: 'depth',
		FILTER_CODES: OPT_NOT_SUPPORTED,
		FILTER_REGEX: OPT_NOT_SUPPORTED,
		FILTER_SIZE: OPT_NOT_SUPPORTED,
		FILTER_WORDS: OPT_NOT_SUPPORTED,
		FOLLOW_REDIRECT: OPT_NOT_SUPPORTED,
		MATCH_CODES: OPT_NOT_SUPPORTED,
		MATCH_REGEX: OPT_NOT_SUPPORTED,
		MATCH_SIZE: OPT_NOT_SUPPORTED,
		MATCH_WORDS: OPT_NOT_SUPPORTED,
		METHOD: OPT_NOT_SUPPORTED,
		PROXY: 'proxy',
		RATE_LIMIT: 'rate-limit',
		RETRIES: 'retry',
		THREADS: 'concurrency',
		TIMEOUT: 'timeout',
		USER_AGENT: OPT_NOT_SUPPORTED,
		'store_responses': 'sr',
		'form_fill': 'aff',
		'field_scope': 'field-scope',
	}
	opt_value_map = {DELAY: lambda x: int(x) if isinstance(x, float) else x}
	item_loaders = [JSONSerializer()]
	install_pre = {'apk': ['libc6-compat', 'chromium'], 'apt': CHROMIUM_DEPS_APT}
	install_version = 'v1.9.0'
	install_cmd = 'go install -v github.com/projectdiscovery/katana/cmd/katana@[install_version]'
	github_handle = 'projectdiscovery/katana'
	proxychains = False
	proxy_socks5 = True
	proxy_http = True
	profile = lambda opts: katana.dynamic_profile(opts)  # noqa: E731

	@staticmethod
	def dynamic_profile(opts):
		headless = katana._get_opt_value(
			opts,
			'headless',
			opts_conf=dict(katana.opts, **katana.meta_opts),
			opt_aliases=opts.get('aliases', []),
		)
		# Headless crawls render pages in a browser and can hold large result
		# sets in memory (deduplicating/forwarding tens of thousands of URLs),
		# which has caused workers to exceed the `large` memory budget and get
		# evicted under node memory pressure. Use `extra_large` for headroom.
		return 'extra_large' if headless is True else 'medium'

	@staticmethod
	def on_init(self):
		form_fill = self.get_opt_value('form_fill')
		form_extraction = self.get_opt_value('form_extraction')
		store_responses = self.get_opt_value('store_responses')
		output_folder = shlex.quote(f'{self.reports_folder}/.outputs')
		if form_fill or form_extraction or store_responses:
			self.cmd += f' -srd {output_folder}'
		apply_system_browser(self, self.get_opt_value('headless'))
		self._techs = {}

	@staticmethod
	def on_cmd_opts(self, opts):
		# Browser flags need headless mode: katana refuses to start with -no-sandbox alone, and -system-chrome does nothing
		if not self.get_opt_value('headless'):
			opts.pop('no_sandbox', None)
			opts.pop('system_chrome', None)
		return opts

	@staticmethod
	def on_json_loaded(self, item):
		response = item.get('response', {})
		parsed_url = urlparse(item['request']['endpoint'])
		url_without_params = str(urlunparse(parsed_url._replace(query='')))
		params = parsed_url.query.split('&')
		tags = []
		headless = self.get_opt_value('headless')
		if headless:
			tags.append('headless')
		if not response:
			return item
		techs = item['response'].get('technologies', [])

		# Forms
		forms = response.get('forms', [])
		if forms:
			for form in forms:
				method = form['method']
				url = Url(
					form['action'],
					host=parsed_url.hostname,
					method=method,
					stored_response_path=response['stored_response_path'],
					request_headers=self.get_opt_value('header', preprocess=True),
				)
				yield url
				params = form.get('parameters', [])
				yield Tag(
					category='info',
					name='form',
					value=form['action'],
					match=form['action'],
					stored_response_path=response['stored_response_path'],
					extra_data={
						'method': form['method'],
						'enctype': form.get('enctype', ''),
						'parameters': params,
					},
				)

		# URL
		url = Url(
			url=item['request']['endpoint'],
			host=parsed_url.hostname,
			method=item['request'].get('method', ''),
			request_headers=self.get_opt_value('header', preprocess=True),
			time=item['timestamp'],
			status_code=item['response'].get('status_code'),
			content_length=item['response'].get('content_length', 0),
			tech=techs,
			stored_response_path=item['response'].get('stored_response_path', ''),
			response_headers=item['response'].get('headers', {}),
			tags=tags,
		)
		yield url

		# URL params
		for param in params:
			if not param:
				continue
			split_param = param.split('=')
			param_name = split_param[0]
			param_value = None
			if len(split_param) > 1:
				param_value = split_param[1]
			if param_name in EXCLUDED_PARAMS:
				continue
			tag = Tag(
				category='info',
				name='url_param',
				value=param_name,
				match=url_without_params,
				extra_data={'value': param_value, 'url': item['request']['endpoint']},
			)
			yield tag

		# Technologies
		for tech in url.get_techs():
			print = True
			seen = self._techs.setdefault(url.host, [])
			key = (tech.product, tech.version)
			print = key not in seen
			if print:
				seen.append(key)
			self.add_result(tech, print=print)

	@staticmethod
	def on_item(self, item):
		if not isinstance(item, (Url, Tag)):
			return item
		store_responses = self.get_opt_value('store_responses')
		if store_responses and os.path.exists(item.stored_response_path):
			with open(item.stored_response_path, 'r', encoding='latin-1') as fin:
				data = fin.read().splitlines(True)
				if not data:
					return item
				first_line = data[0]
			with open(item.stored_response_path, 'w', encoding='latin-1') as fout:
				fout.writelines(data[1:])
				fout.writelines('\n')
				fout.writelines(first_line)
		return item

	@staticmethod
	def on_end(self):
		store_responses = self.get_opt_value('store_responses')
		index_rpath = f'{self.reports_folder}/.outputs/index.txt'
		if store_responses and os.path.exists(index_rpath):
			os.remove(index_rpath)
