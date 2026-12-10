from secator.decorators import task
from secator.definitions import (DELAY, HOST_PORT, OPT_NOT_SUPPORTED, PROXY, RATE_LIMIT, RETRIES, THREADS,
								 TIMEOUT)
from secator.output_types import Port, Technology
from secator.serializers import JSONSerializer
from secator.tasks._categories import Recon
from secator.technology import split_version


@task()
class nerva(Recon):
	"""Fingerprint the service running on an open port."""
	cmd = 'nerva'
	input_types = [HOST_PORT]
	output_types = [Port, Technology]
	tags = ['port', 'service', 'fingerprint']
	input_flag = '-t'
	file_flag = '-l'
	json_flag = '--json'
	opt_prefix = '--'
	opts = {
		'fast': {'is_flag': True, 'default': False, 'help': 'Only run the plugin of the default service for each port'},
		'udp': {'is_flag': True, 'short': 'U', 'default': False, 'help': 'Run UDP plugins'},
	}
	opt_key_map = {
		DELAY: OPT_NOT_SUPPORTED,
		PROXY: 'proxy',
		RATE_LIMIT: 'rate-limit',
		RETRIES: OPT_NOT_SUPPORTED,
		THREADS: 'workers',
		TIMEOUT: 'timeout',
	}
	opt_value_map = {
		TIMEOUT: lambda x: int(x) * 1000 if x and int(x) > 0 else None,  # convert to milliseconds
	}
	item_loaders = [JSONSerializer()]
	install_version = 'v1.94.0'
	install_cmd = 'go install -v github.com/praetorian-inc/nerva/cmd/nerva@[install_version]'
	github_handle = 'praetorian-inc/nerva'
	proxychains = False
	proxy_socks5 = True
	proxy_http = True
	profile = 'small'

	@staticmethod
	def on_json_loaded(self, item):
		ip = item['ip']
		host = item.get('host') or ip
		service = item['protocol']
		metadata = item.get('metadata') or {}
		cpes = metadata.pop('cpes', [])
		confidence = metadata.pop('confidence', 'high')
		# Raw dumps: the HTTP probe reports the headers, the SSH key exchange lists are a Go map string
		for key in ('response_headers', 'algo', 'host_key'):
			metadata.pop(key, None)
		# A bare version (mysql: '8.0.46'), or for HTTP the Server header ('nginx/1.25.5', 'Apache/2.4.62 (Debian)').
		# SSH reports none: read it from the banner ('SSH-2.0-OpenSSH_9.6p1 Ubuntu-3' -> 'OpenSSH_9.6p1 Ubuntu-3').
		raw_version = item.get('version')
		if not raw_version and service == 'ssh':
			banner = metadata.get('banner', '').strip().split('-', 2)
			raw_version = banner[2] if len(banner) == 3 else ''  # no software field: no version
		product, version = split_version(raw_version)
		product = product or service
		extra_data = {**metadata, 'name': service, 'product': product, 'version': version}
		yield Port(
			port=item['port'],
			ip=ip,
			host=host,
			state='open',
			service_name=f'{product}/{version}' if version else service,
			cpes=cpes,
			protocol=item.get('transport', 'tcp'),
			extra_data={k: v for k, v in extra_data.items() if v not in ('', None)},
			service_confidence=confidence,
			tags=['tls'] if item.get('tls') else [],
		)
		if version:
			yield Technology(
				match=f'{host}:{item["port"]}',
				product=product,
				version=version,
				extra_data={'cpe': cpes} if cpes else {},
			)
