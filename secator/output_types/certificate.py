import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from secator.config import CONFIG
from secator.definitions import CERTIFICATE_STATUS_UNKNOWN
from secator.output_types import OutputType, Vulnerability
from secator.utils import format_object, rich_to_ansi, to_datetime


@dataclass
class Certificate(OutputType):
	host: str
	fingerprint_sha256: str = field(default='')
	ip: str = field(default='', compare=False)
	raw_value: str = field(default='', compare=False)
	subject_cn: str = field(default='', compare=False)
	subject_an: list[str] = field(default_factory=list, compare=False)
	not_before: datetime = field(default=None, compare=False)
	not_after: datetime = field(default=None, compare=False)
	issuer_dn: str = field(default='', compare=False)
	issuer_cn: str = field(default='', compare=False)
	issuer: str = field(default='', compare=False)
	self_signed: bool = field(default=True, compare=False)
	trusted: bool = field(default=False, compare=False)
	status: str = field(default=CERTIFICATE_STATUS_UNKNOWN, compare=False)
	keysize: int = field(default=None, compare=False)
	serial_number: str = field(default='', compare=False)
	ciphers: list[str] = field(default_factory=list, compare=False)
	extra_data: dict = field(default_factory=dict, repr=True, compare=False)
	# parent_certificate: 'Certificate' = None  # noqa: F821
	confidence: str = field(default='high', compare=False)
	confidence_nb: int = field(default=0, compare=False)
	is_false_positive: bool = field(default=False, compare=False)
	_source: str = field(default='', repr=True, compare=False)
	_type: str = field(default='certificate', repr=True)
	_timestamp: int = field(default_factory=lambda: time.time(), compare=False)
	_uuid: str = field(default='', repr=True, compare=False)
	_context: dict = field(default_factory=dict, repr=True, compare=False)
	_tagged: bool = field(default=False, repr=True, compare=False)
	_duplicate: bool = field(default=False, repr=True, compare=False)
	_related: list = field(default_factory=list, compare=False)
	_table_fields = ['ip', 'host', 'extra_data']
	_sort_by = ('ip',)
	_target_fields = ['host']
	_group_by = ('host', 'fingerprint_sha256')  # one row per served certificate (same as its identity)
	_group_aggregate = '_source'

	def __post_init__(self):
		super().__post_init__()
		self.not_before = self.get_datetime(self.not_before)
		self.not_after = self.get_datetime(self.not_after)

	def __str__(self) -> str:
		return self.subject_cn

	def is_expired(self, months=0) -> bool:
		if self.not_after:
			return self.not_after < datetime.now(timezone.utc) + timedelta(days=months * 30)
		return True

	def is_wildcard(self) -> bool:
		return self.subject_cn and self.subject_cn.startswith('*')

	@staticmethod
	def format_date(date):
		if date:
			return date.strftime(CONFIG.cli.date_format)
		return '?'

	@staticmethod
	def get_datetime(date):
		# Shared parser: also reads back what each driver stores (ISO 'T' / space-separated
		# strings from json/sqlite/api, aware datetimes from mongodb), not just '...Z' strings.
		return to_datetime(date)

	def get_vulnerabilities(self):
		if self.is_expired():
			yield Vulnerability(
				name='SSL certificate expired',
				description='The SSL certificate is expired. This can easily lead to domain takeovers',
				matched_at=self.host,
				tags=['ssl', 'tls'],
				severity='high',
				confidence='high',
				extra_data={
					'expiration_date': self.format_date(self.not_after),
				},
			)

	def __rich__(self) -> str:
		s = f'📜 [bold white]{self.host}[/]'
		if self.status != CERTIFICATE_STATUS_UNKNOWN:
			s += f' [cyan]{self.status}[/]'
		if self.is_wildcard():
			s += r' \[[yellow]wildcard[/]]'
		expiry_date = Certificate.format_date(self.not_after)
		if self.is_expired():
			s += rf' \[[red][bold]expired[/] since {expiry_date}[/]]'
		elif self.is_expired(months=2):
			s += rf' \[[red][bold]expires soon[/] on {expiry_date}[/]]'
		else:
			s += rf' \[[green][bold]valid[/] until {expiry_date}[/]]'
		if self.subject_cn:
			s += rf' \[[red][bold]cn[/]={self.subject_cn}[/]]'
		if self.subject_an:
			s += rf' \[[orange4][bold]an[/]={", ".join(self.subject_an)}[/]]'
		if self.issuer:
			s += rf' \[[magenta][bold]issuer[/]={self.issuer}[/]]'
		elif self.issuer_cn:
			s += rf' \[[magenta][bold]issuer_cn[/]={self.issuer_cn}[/]]'
		s += rf' \[[cyan][bold]fingerprint_sha256[/]={self.fingerprint_sha256[:10]}[/]]'
		if self.extra_data:
			s += format_object(self.extra_data, 'yellow')
		return s

	def __repr__(self) -> str:
		return rich_to_ansi(self.__rich__())
