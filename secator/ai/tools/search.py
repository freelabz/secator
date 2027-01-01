"""web_search: search the public web (DuckDuckGo, Sploitus for exploits, Tavily when a key is configured)."""
import html
import re
import ssl
import urllib.request
from urllib.parse import parse_qs, urlencode, urlparse

from secator.ai.tools.base import BaseTool, ToolError, result_context
from secator.ai.tools.web import _TIMEOUT, _UA, ai_web_verify, clamp, web_proxy
from secator.config import CONFIG
from secator.output_types import Ai, Info
from secator.requests import requests
from secator.utils import debug

VALID_MODES = ('answer', 'links', 'exploit')
_SORTS = ('default', 'date', 'score')
_DDG_URL = 'https://html.duckduckgo.com/html/'
_DDG_IA_URL = 'https://api.duckduckgo.com/'
_SPLOITUS_URL = 'https://sploitus.com/search'
_TAVILY_URL = 'https://api.tavily.com/search'
_KEENABLE_URL = 'https://api.keenable.ai/v1/search'
_KEENABLE_TIMEOUT = 10
_KEENABLE_SNIPPET_CHARS = 600
_KEENABLE_TITLE_CHARS = 200
# The DuckDuckGo HTML endpoint answers a bare client with a challenge page: send what a browser sends.
_DDG_HEADERS = {
	'User-Agent': _UA,
	'Content-Type': 'application/x-www-form-urlencoded',
	'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
	'Accept-Language': 'en-US,en;q=0.9',
	'Origin': 'https://html.duckduckgo.com',
	'Referer': 'https://html.duckduckgo.com/',
	'Sec-Fetch-Dest': 'document',
	'Sec-Fetch-Mode': 'navigate',
	'Sec-Fetch-Site': 'same-origin',
}
_DDG_LINK_RE = re.compile(r'result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.S)
_DDG_SNIPPET_RE = re.compile(r'result__snippet"[^>]*>(.*?)</a>', re.S)


def _net():
	"""What every engine request shares: the timeout, the configured proxy, the TLS check of fetch_url."""
	proxy = web_proxy()
	return {'timeout': _TIMEOUT, 'proxies': {'http': proxy, 'https': proxy} if proxy else None, 'verify': ai_web_verify()}


def _json_api(engine, method, url, headers, **kwargs):
	"""Decoded JSON answer of a search API; {} when the request failed (an engine fault is "no results")."""
	try:
		resp = requests.request(method, url, headers={'User-Agent': _UA, **headers}, **_net(), **kwargs)
		resp.raise_for_status()
		return resp.json()
	except Exception as e:
		debug(f'{engine} failed: {e}', sub='ai.web_search')
		return {}


def _urlopen(req):
	"""Open ``req`` with urllib under the same proxy (http and https ones only) and TLS check."""
	net = _net()
	verify, proxies = net['verify'], net['proxies']
	context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
	if not verify:
		context.check_hostname = False
		context.verify_mode = ssl.CERT_NONE
	if not proxies:
		return urllib.request.urlopen(req, timeout=_TIMEOUT, context=context)
	if not urlparse(proxies['https']).scheme.startswith('http'):
		raise ValueError('socks web_proxy_url is not supported by the urllib engine')
	handlers = urllib.request.ProxyHandler(proxies), urllib.request.HTTPSHandler(context=context)
	return urllib.request.build_opener(*handlers).open(req, timeout=_TIMEOUT)


def _strip_tags(fragment):
	"""An HTML fragment as plain text."""
	return re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', '', html.unescape(fragment or ''))).strip()


def _unwrap_ddg_url(href):
	"""The target of a DuckDuckGo redirect link (``//duckduckgo.com/l/?uddg=<encoded>``); other URLs as they are."""
	if href.startswith('//'):
		href = 'https:' + href
	try:
		parsed = urlparse(href)
	except ValueError:
		return href
	host = parsed.netloc.lower().split(':')[0]
	if (host == 'duckduckgo.com' or host.endswith('.duckduckgo.com')) and parsed.path.startswith('/l/'):
		# parse_qs has already percent-decoded `uddg`: decoding again would turn an encoded delimiter into a real one.
		return parse_qs(parsed.query).get('uddg', [href])[0]
	return href


def duckduckgo_search(query, max_results=5):
	"""``web_result`` rows scraped from the DuckDuckGo HTML endpoint; [] on a fault or a challenge page.

	Read with urllib, not the shared ``requests`` session: the endpoint fingerprints that client and answers
	it with a challenge whatever the headers.
	"""
	try:
		req = urllib.request.Request(_DDG_URL, data=urlencode({'q': query, 'kl': 'us-en'}).encode(), headers=_DDG_HEADERS)
		with _urlopen(req) as resp:
			status, body = resp.status, resp.read().decode('utf-8', 'ignore')
	except Exception as e:
		debug(f'duckduckgo search failed: {e}', sub='ai.web_search')
		return []
	if status == 202 or 'result__a' not in body:  # the challenge is a 2xx without results
		debug(f'duckduckgo anomaly/empty response (status={status}) for {query!r}', sub='ai.web_search')
		return []
	results = []
	links = list(_DDG_LINK_RE.finditer(body))
	for link, following in zip(links, links[1:] + [None]):
		url = _unwrap_ddg_url(html.unescape(link.group(1)))
		if not url.startswith('http'):
			continue
		# A hit's snippet sits before the next link: looking further would give it the next hit's snippet.
		snippet = _DDG_SNIPPET_RE.search(body, link.end(), following.start() if following else len(body))
		results.append({'_type': 'web_result', 'title': _strip_tags(link.group(2)), 'url': url,
		                'snippet': _strip_tags(snippet.group(1)) if snippet else ''})
		if len(results) >= max_results:
			break
	return results


def _topics(topics):
	"""Related topics of an instant answer, with the grouped ones (``{Name, Topics: [...]}``) flattened."""
	for topic in topics:
		if isinstance(topic, dict) and topic.get('Topics'):
			yield from _topics(topic['Topics'])
		elif isinstance(topic, dict) and topic.get('FirstURL'):
			yield topic


def ddg_instant_answer(query, max_results=5):
	"""``web_answer`` (the abstract) and ``web_result`` rows (related topics) of the DuckDuckGo Instant Answer API.

	The API is not challenge-gated but only knows well-known entities and concepts.
	"""
	data = _json_api('duckduckgo instant-answer', 'GET', _DDG_IA_URL, {'Accept': 'application/json'},
	                 params={'q': query, 'format': 'json', 'no_html': '1', 'no_redirect': '1'})
	results = []
	abstract = (data.get('AbstractText') or '').strip()
	if abstract:
		results.append({'_type': 'web_answer', 'title': (data.get('Heading') or query).strip(),
		                'url': data.get('AbstractURL') or '', 'snippet': abstract})
	for topic in _topics(data.get('RelatedTopics') or []):
		if len(results) >= max_results:
			break
		text = (topic.get('Text') or '').strip()
		results.append({'_type': 'web_result', 'title': text[:120], 'url': topic.get('FirstURL') or '', 'snippet': text})
	return results


def sploitus_search(query, max_results=10, sort='default', exploit_type='exploits'):
	"""``exploit_result`` rows (exploit code and PoCs, or offensive tools) of the Sploitus search API."""
	data = _json_api('sploitus search', 'POST', _SPLOITUS_URL, {'Accept': 'application/json'},
	                 json={'type': exploit_type, 'sort': sort, 'query': query, 'title': False, 'offset': 0})
	return [{
		'_type': 'exploit_result',
		'title': (hit.get('title') or '').strip(),
		'url': hit.get('href') or '',
		'score': hit.get('score'),
		'type': (hit.get('type') or '').strip(),
		'published': (hit.get('published') or '').strip(),
	} for hit in (data.get('exploits') or [])[:max_results]]


def tavily_search(query, max_results, api_key):
	"""A synthesized ``web_answer`` and its ``web_result`` sources from the Tavily API."""
	max_results = min(max_results, 20)
	data = _json_api('tavily search', 'POST', _TAVILY_URL, {'Authorization': f'Bearer {api_key}'}, json={
		'query': query, 'max_results': max_results, 'include_answer': True, 'search_depth': 'basic'})
	results = []
	answer = (data.get('answer') or '').strip()
	if answer:
		results.append({'_type': 'web_answer', 'title': 'Synthesized answer', 'url': '', 'snippet': answer})
	return results + [{
		'_type': 'web_result',
		'title': (hit.get('title') or '').strip(),
		'url': hit.get('url') or '',
		'snippet': (hit.get('content') or '').strip(),
	} for hit in (data.get('results') or [])[:max_results]]


def keenable_search(query, max_results=5, api_key=''):
	"""Keyed Keenable search; [] when no key, as ``tavily_search`` does, and on any error."""
	if not api_key:
		return []
	max_results = clamp(max_results, 1, 20, 5)
	net = _net()
	try:
		resp = requests.post(
			_KEENABLE_URL,
			json={'query': query, 'max_results': max_results},
			headers={'Content-Type': 'application/json', 'X-API-Key': api_key},
			timeout=_KEENABLE_TIMEOUT,
			proxies=net['proxies'],
			verify=net['verify'],
		)
		resp.raise_for_status()
		data = resp.json()
	except Exception as e:  # noqa: BLE001 - fail soft: fall back to DuckDuckGo
		debug(f'keenable search failed: {e}', sub='ai.web_search')
		return []
	hits = data.get('results') if isinstance(data, dict) else None
	if not isinstance(hits, list):
		return []
	results = []
	for hit in hits:
		if len(results) >= max_results:
			break
		if not isinstance(hit, dict):
			continue
		url = hit.get('url')
		if not isinstance(url, str) or not url:
			continue
		text = hit.get('snippet') or ''
		title = hit.get('title') or ''
		snippet = ' '.join(text.split()) if isinstance(text, str) else ''
		results.append({
			'_type': 'web_result',
			'title': title.strip()[:_KEENABLE_TITLE_CHARS] if isinstance(title, str) else '',
			'url': url,
			'snippet': snippet[:_KEENABLE_SNIPPET_CHARS],
		})
	return results


def web_search(query, mode='answer', max_results=5, exploit_type='exploits', sort='default'):
	"""(rows, engine) of a search: Sploitus for exploits, Tavily for an answer when keyed, else DuckDuckGo."""
	if mode == 'exploit':
		return sploitus_search(query, max_results, sort, exploit_type), 'sploitus'
	ws_cfg = CONFIG.addons.ai.web_search
	tavily_key = ws_cfg.tavily_api_key
	if mode == 'answer' and tavily_key:
		results = tavily_search(query, max_results, tavily_key)
		if results:
			return results, 'tavily'
	keenable_key = ws_cfg.keenable_api_key
	if keenable_key:
		results = keenable_search(query, max_results, api_key=keenable_key)
		if results:
			return results, 'keenable'
	results = duckduckgo_search(query, max_results)
	if results:
		return results, 'duckduckgo'
	results = ddg_instant_answer(query, max_results)
	return results, 'duckduckgo_ia' if results else 'duckduckgo'


class WebSearch(BaseTool):
	name = "web_search"
	auto_allow = True
	schema = {"type": "function", "function": {
		"name": "web_search",
		"description": (
			"Search the public web for live external context — CVE write-ups, PoC/exploit repos, "
			"tool docs, hardening notes. Use this for information NOT in the workspace; use "
			"query_workspace for stored findings. Targets/scope are NOT checked (this reads public "
			"sources, it does not touch the engagement targets)."
		),
		"parameters": {
			"type": "object",
			"properties": {
				"query": {
					"type": "string",
					"description": "The search query. Keep it short and keyword-focused; write it in English (engines index English best)."  # noqa: E501
				},
				"mode": {
					"type": "string",
					"enum": ["answer", "links", "exploit"],
					"description": (
						"What you need back (default 'answer'). 'answer' — a synthesized answer over live "
						"sources when configured, else result links. 'links' — a list of source links with "
						"snippets. 'exploit' — exploit code, PoCs and offensive tools (searches Sploitus)."
					)
				},
				"max_results": {
					"type": "integer",
					"description": "Maximum number of results (1-25; default 5).",
					"default": 5
				},
				"exploit_type": {
					"type": "string",
					"enum": ["exploits", "tools"],
					"description": "exploit mode only: 'exploits' (default) for exploit code/PoCs, 'tools' for offensive-security tools."  # noqa: E501
				},
				"sort": {
					"type": "string",
					"enum": ["default", "date", "score"],
					"description": "exploit mode only: order by relevance (default), date (newest), or score (highest CVSS)."  # noqa: E501
				}
			},
			"required": ["query"]
		}
	}}

	def run(self, call, ctx):
		query = str(call.get("query") or "").strip()
		if not query:
			raise ToolError("web_search requires a non-empty `query`.")
		mode = str(call.get("mode") or "answer").lower()
		mode = mode if mode in VALID_MODES else "answer"
		sort = str(call.get("sort") or "default").lower()
		# A `max_results` that is not a number gets the engine's own default.
		results, engine = web_search(
			query, mode=mode, max_results=clamp(call.get("max_results", 5), 1, 25, 10 if mode == "exploit" else 5),
			exploit_type="tools" if str(call.get("exploit_type") or "").lower() == "tools" else "exploits",
			sort=sort if sort in _SORTS else "default")
		yield Ai(content=query, ai_type="web_search",
		         extra_data={"results": results, "count": len(results), "mode": mode, "engine": engine})
		if not results:
			yield Info(message=f"web_search ({mode} via {engine}) returned no results for {query!r}.")
		context = {**result_context(call, ctx), "ai_query_result": True}
		for hit in results:
			yield {**hit, "_context": dict(context)}
