from secator.cpe import cpe_vendor_product
from secator.decorators import task
from secator.definitions import (DELAY, HOST_PORT, OPT_NOT_SUPPORTED, PROXY, RATE_LIMIT, RETRIES, THREADS,
								 TIMEOUT)
from secator.output_types import Port, Technology, Vulnerability
from secator.serializers import JSONSerializer
from secator.tasks._categories import Recon
from secator.technology import split_version

# nerva security findings reported as vulnerabilities: each one is verified on the wire (access granted without
# credentials or with default ones, weak protocol / crypto accepted, dangerous interface answering). Other ids
# (cleartext or exposed-service facts, HTTP header and certificate hygiene, version-based end-of-life or CVE
# guesses) are left out: they are informational, or covered by the HTTP, TLS and CVE matching tasks.
VULN_IDS = frozenset([
	# Protocol and crypto weaknesses
	'ssh-password-auth', 'ssh-weak-cipher', 'ssh-weak-kex', 'ssh-weak-mac',
	'tls-weak-version-ssl3', 'tls-weak-version-10', 'tls-weak-version-11',
	'tls-anon-cipher', 'tls-null-cipher', 'tls-export-cipher', 'tls-rc4-cipher', 'tls-3des-cipher',
	'smb-signing-not-required', 'smb-v1-enabled', 'smb-null-session', 'smb-guest-access', 'rdp-nla-disabled',
	'kerberos-preauth-not-required', 'kerberos-weak-etypes', 'ldap-anonymous-bind',
	# Datastores, brokers and services answering without credentials or with default ones
	'redis-no-auth', 'mongodb-no-auth', 'postgresql-no-auth', 'mysql-no-auth', 'oracle-no-auth',
	'mssql-default-creds', 'cassandra-no-auth', 'memcached-no-auth', 'influxdb-no-auth', 'elasticsearch-no-auth',
	'kafka-no-sasl', 'nats-no-auth', 'mqtt-no-auth', 'amqp-default-creds', 'amqp-anonymous-access',
	'ftp-anonymous-login', 'snmp-default-community', 'ipmi-anonymous-login', 'ipmi-cipher-zero',
	'x11-unauth-access', 'winrm-no-auth', 'vault-unsealed-anonymous', 'docker-unauth-api',
	'docker-registry-unauthenticated-catalog', 'rtsp-unauthenticated-stream', 'rtmp-unauthenticated-stream',
	'ollama-unauthenticated-api', 'localai-unauthenticated-api', 'tgi-unauthenticated-api',
	'open-webui-unauthenticated-api', 'gradio-unauthenticated-interface',
	's7comm-no-protection', 'opcua-no-security', 'opcua-weak-security',
	# Code execution or takeover interfaces, unclaimed setup wizards
	'malware-backdoor', 'jdwp-exposed', 'jenkins-script-console', 'kudu-unauthenticated-console',
	'kudu-unauthenticated-api', 'oracle-em-agent-unauthenticated', 'oracle-webcenter-content-idc-anonymous',
	'portainer-setup-exposed', 'vault-uninitialized', 'dify-setup-not-started', 'open-webui-onboarding-exposed',
	# Data leaks and abusable features
	'git-source-code-exposed', 'svn-source-code-exposed', 'nfs-exports', 'dns-zone-transfer', 'ntp-monlist',
	'oracle-reports-info-disclosure', 'smtp-open-relay', 'smtp-vrfy-enabled',
])


# Services whose reported version is the wire protocol's (AJP 1.3, RFB 3.8, X11 11.0, MQTT 5.0, ...), not the product's.
PROTOCOL_VERSIONED = frozenset(['ajp', 'kafka', 'kerberos', 'mqtt', 'sccp', 'smpp', 'vnc', 'x11'])

# Protocols that name one product: a technology is reported for them even without version or CPE. Other protocols
# (http, ssh, ftp, ...) have many implementations: there, a bare technology would only repeat the port's service.
PRODUCT_PROTOCOLS = frozenset([
	'cassandra', 'elasticsearch', 'influxdb', 'kafka', 'memcached', 'mongodb', 'mssql', 'mysql', 'postgresql', 'rdp',
	'redis', 'winrm',
])

# Well-known ONC RPC program numbers, to summarise the rpcbind registrations.
RPC_PROGRAMS = {
	100000: 'portmapper', 100001: 'rstatd', 100002: 'rusersd', 100003: 'nfs', 100004: 'ypserv', 100005: 'mountd',
	100007: 'ypbind', 100008: 'walld', 100009: 'yppasswdd', 100011: 'rquotad', 100021: 'nlockmgr', 100024: 'status',
	100083: 'ttdbserverd', 100227: 'nfs_acl', 100232: 'sadmind', 150001: 'pcnfsd', 300019: 'amd',
}

EXTRA_DATA_MAX_LEN = 256


def short_value(value):
	"""Return a metadata value as a short scalar for extra_data, or None to drop it.

	Lists of scalars are joined; nested lists / dicts and long strings are dropped; NUL padding is removed.
	"""
	if isinstance(value, list) and all(isinstance(v, (str, int, float)) for v in value):
		value = ', '.join(str(v).replace('\x00', '').strip() for v in value)
	if isinstance(value, str):
		value = value.replace('\x00', '').strip()
		return value if 0 < len(value) <= EXTRA_DATA_MAX_LEN else None
	if isinstance(value, (bool, int, float)):
		return value
	return None


def product_cpes(product, cpes):
	"""The CPEs naming this product (e.g. 'Nginx' -> cpe:2.3:a:f5:nginx:...), out of all the service's CPEs."""
	name = product.lower()
	return [c for c in cpes if (cpe_vendor_product(c) or ('', '~'))[1].replace('_', ' ') in name]


@task()
class nerva(Recon):
	"""Fingerprint the service running on an open port."""
	cmd = 'nerva'
	input_types = [HOST_PORT]
	output_types = [Port, Technology, Vulnerability]
	tags = ['port', 'service', 'fingerprint']
	input_flag = '-t'
	file_flag = '-l'
	json_flag = '--json'
	opt_prefix = '--'
	opts = {
		'fast': {'is_flag': True, 'default': False, 'help': 'Only run the plugin of the default service for each port'},
		'udp': {'is_flag': True, 'short': 'U', 'default': False, 'help': 'Run UDP plugins'},
		'default_logins': {
			'is_flag': True, 'default': False,
			'help': (
				'Also try default and empty logins (MSSQL sa, MySQL root, AMQP guest, SNMP public, FTP anonymous) and '
				'other misconfiguration checks. Note: the SSH probe always tries one admin/admin login to detect '
				'password authentication, nerva has no option to turn it off'
			),
		},
	}
	opt_key_map = {
		'default_logins': 'misconfigs',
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
		match = f'{host}:{item["port"]}'
		service = item['protocol']
		metadata = item.get('metadata') or {}
		cpes = metadata.pop('cpes', [])
		confidence = metadata.pop('confidence', 'high')
		# Raw dumps: the HTTP probe reports the headers, the SSH key exchange lists are a Go map string
		for key in ('response_headers', 'algo', 'host_key'):
			metadata.pop(key, None)
		# Products found by the HTTP / banner fingerprinters ('Nginx:1.25.5', 'Python'), with their details by name
		technologies = metadata.pop('technologies', None) or []
		fingerprints = metadata.pop('fingerprint_metadata', None) or {}
		# A bare version (mysql: '8.0.46'), or for HTTP the Server header ('nginx/1.25.5', 'Apache/2.4.62 (Debian)').
		# SSH reports none: read it from the banner ('SSH-2.0-OpenSSH_9.6p1 Ubuntu-3' -> 'OpenSSH_9.6p1 Ubuntu-3').
		raw_version = '' if service in PROTOCOL_VERSIONED else item.get('version')
		if not raw_version and service == 'ssh':
			banner = metadata.get('banner', '').strip().split('-', 2)
			raw_version = banner[2] if len(banner) == 3 else ''  # no software field: no version
		product, version = split_version(raw_version)
		product = product or service
		if service == 'rpc':  # one entry per registration: keep the program names
			entries = metadata.pop('entries', None) or []
			metadata['rpc_programs'] = list(dict.fromkeys(
				RPC_PROGRAMS.get(entry.get('program'), str(entry.get('program'))) for entry in entries))
		for name, details in fingerprints.items():
			for key, value in (details if isinstance(details, dict) else {}).items():
				if key not in ('product', 'vendor', 'version'):  # these go to the technology
					metadata.setdefault(f'fingerprint_{key}', value)
		extra_data = {k: short_value(v) for k, v in metadata.items()}
		extra_data.update({'name': service, 'product': product, 'version': version})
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
		# The service's product, then each fingerprinted one. The service CPEs name the service's product,
		# unless fingerprinters ran: then each product only gets the CPEs naming it.
		service_cpes = product_cpes(product, cpes) if technologies else cpes
		found = []
		# A technology needs a product: a version, a CPE, a product name, or a protocol that names one
		if version or service_cpes or product != service or service in PRODUCT_PROTOCOLS:
			found.append((product, version, '', service_cpes))
		for tech in technologies:
			name, _, tech_version = str(tech).partition(':')
			details = fingerprints.get(name) if isinstance(fingerprints.get(name), dict) else {}
			tech_version = tech_version or str(details.get('version') or '')
			if tech_version in (details.get('spec_version'), details.get('protocol_version')):
				tech_version = ''  # e.g. 'openapi:3.1.0' is the spec version
			found.append((name, tech_version, str(details.get('vendor') or ''), product_cpes(name, cpes)))
		seen = set()
		for name, tech_version, vendor, tech_cpes in found:
			technology = Technology(
				match=match,
				product=name,
				version=tech_version,
				vendor=vendor,
				extra_data={'cpe': tech_cpes} if tech_cpes else {},
			)
			if technology.product.lower() not in seen:
				seen.add(technology.product.lower())
				yield technology
		for finding in item.get('security_findings') or []:
			if finding['id'] not in VULN_IDS:
				continue
			yield Vulnerability(
				name=finding.get('title') or finding['id'],
				id=finding['id'],
				provider='nerva',
				matched_at=match,
				ip=ip,
				confidence='high',
				severity=finding.get('severity', 'unknown'),
				cvss_vec=finding.get('cvss', ''),
				description=finding.get('description', ''),
				impact=finding.get('impact', ''),
				remediation=finding.get('recommendation', ''),
				tags=[service, 'misconfiguration'],
				extra_data={'evidence': finding['evidence']} if finding.get('evidence') else {},
			)
