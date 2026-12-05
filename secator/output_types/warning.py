from dataclasses import dataclass, field
import time
from secator.output_types import OutputType
from secator.utils import rich_from_markup, rich_to_ansi, rich_escape as _s


@dataclass
class Warning(OutputType):
	message: str
	message_color: str = field(default='', compare=False)
	task_id: str = field(default='', compare=False)
	_source: str = field(default='', repr=True)
	_type: str = field(default='warning', repr=True)
	_timestamp: int = field(default_factory=lambda: time.time(), compare=False)
	_uuid: str = field(default='', repr=True, compare=False)
	_context: dict = field(default_factory=dict, repr=True, compare=False)
	_duplicate: bool = field(default=False, repr=True, compare=False)
	_related: list = field(default_factory=list, compare=False)

	_table_fields = ['task_name', 'message']
	_sort_by = ('_timestamp',)

	def __post_init__(self):
		super().__post_init__()
		text = rich_from_markup(self.message)
		if text is None:  # not markup (e.g. code like '[e.__cause__]' or a stray '[/]'): show it literally
			self.message_color = _s(self.message)
		else:
			self.message_color, self.message = self.message, text.plain

	def __rich__(self):
		source = (self._context or {}).get('node_id') or self._source
		prefix = f'[dim]{_s(source)}[/] ' if source else ''
		# Yellow warning (tag + message), like a typical terminal; keep the message's own
		# inline markup (message_color) intact. The outer [yellow] is left open to run to
		# end-of-line (the message is the last token) rather than closed with a trailing [/]:
		# a message ending in a backslash would otherwise escape the '[' of that close tag
		# and leak a literal '[/]'.
		s = rf"\[[yellow]WRN[/]] {prefix}[yellow]{self.message_color}"
		return s

	def __repr__(self):
		return rich_to_ansi(self.__rich__())
