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
		'misconfigs': {'is_flag': True, 'default': False, 'help': 'Run the misconfiguration checks (more active: anonymous logins, default credentials)'},  # noqa: E501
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
		for finding in item.get('security_findings') or []:
			if finding['id'] not in VULN_IDS:
				continue
			yield Vulnerability(
				name=finding.get('title') or finding['id'],
				id=finding['id'],
				provider='nerva',
				matched_at=f'{host}:{item["port"]}',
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
