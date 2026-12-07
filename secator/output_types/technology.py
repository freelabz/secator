import time
from dataclasses import dataclass, field

from secator.output_types import OutputType
from secator.utils import rich_escape as _s
from secator.utils import rich_to_ansi


@dataclass
class Technology(OutputType):
	product: str
	match: str
	version: str = None
	vendor: str = field(default='', compare=False)
	key: str = field(default='', compare=False)
	cpe: str = field(default='', compare=False)
	extra_data: dict = field(default_factory=dict, repr=True, compare=False)
	tags: list = field(default_factory=list, compare=False)
	confidence: str = field(default='high', compare=False)
	confidence_nb: int = field(default=0, compare=False)
	is_false_positive: bool = field(default=False, compare=False)
	_source: str = field(default='', repr=True, compare=False)
	_type: str = field(default='technology', repr=True)
	_timestamp: float = field(default_factory=lambda: time.time(), compare=False)
	_uuid: str = field(default='', repr=True, compare=False)
	_context: dict = field(default_factory=dict, repr=True, compare=False)
	_tagged: bool = field(default=False, repr=True, compare=False)
	_duplicate: bool = field(default=False, repr=True, compare=False)
	_related: list = field(default_factory=list, compare=False)

	_table_fields = ['match', 'product', 'version', 'extra_data']
	_sort_by = ('match', 'product', 'version')
	# one row per product:version (product when no version); `match` (where it was seen) is the
	# aggregate, so a grouped row maps each location to its own _uuids
	_group_by = (('{product}:{version}', 'product'),)
	_group_aggregate = 'match'

	def __post_init__(self):
		super().__post_init__()
		# One identity whatever tool found it: catalog display name, split-off version,
		# CPE-style `vendor:product` key (see secator/data/technologies.yaml).
		from secator.cpe import version_cpe
		from secator.technology import normalize_technology
		cpes = (self.extra_data or {}).get('cpe')
		norm = normalize_technology(self.product, self.version, self.vendor, cpes)
		if norm['product'] and norm['product'] != self.product:
			self.extra_data = {**(self.extra_data or {}), 'raw_product': self.product}
			self.product = norm['product']
		self.version = norm['version']  # the given version, else the embedded one; none for a versionless alias
		self.vendor = norm['vendor'] or self.vendor
		self.key = norm['key'] or self.key
		if norm['method'] == 'fuzzy':  # approximate identity: consumers should not trust it fully
			self.extra_data = {**(self.extra_data or {}), 'key_match': 'fuzzy'}
		# CPE 2.3 of this product at this version (vulnerability lookups match it exactly, unlike a
		# free-text name). Not built from a fuzzy key: a wrong CPE would be trusted as exact.
		self.cpe = self.cpe or version_cpe(self.version, norm['key'] if norm['method'] != 'fuzzy' else '', cpes)

	def __str__(self) -> str:
		return self.match

	def __rich__(self) -> str:
		s = '📦 '
		s += f'[bold orange3]{_s(self.product)}[/]'
		if self.version:
			s += f'/[red]{self.version}[/]'
		s += f' found @ {self.match}'
		if self.extra_data:
			ed = ''
			for k, v in self.extra_data.items():
				sep = ' '
				# `raw_product` only preserves the pre-normalization name as data; the
				# normalized product is already shown above, so printing it is redundant.
				if not v or k == 'raw_product':
					continue
				ed += f'\n    [bold red]{_s(k)}[/]:{sep}[yellow]{_s(v)}[/]'
			s += ed
		return s

	def __repr__(self) -> str:
		return rich_to_ansi(self.__rich__())
