from dataclasses import dataclass, field
import time
from secator.output_types import OutputType
from secator.utils import rich_to_ansi, rich_from_markup, rich_escape as _s


@dataclass
class Info(OutputType):
	message: str
	task_id: str = field(default='', compare=False)
	_source: str = field(default='', repr=True)
	_type: str = field(default='info', repr=True)
	_timestamp: int = field(default_factory=lambda: time.time(), compare=False)
	_uuid: str = field(default='', repr=True, compare=False)
	_context: dict = field(default_factory=dict, repr=True, compare=False)
	_duplicate: bool = field(default=False, repr=True, compare=False)
	_related: list = field(default_factory=list, compare=False)

	_table_fields = ['message', 'task_id']
	_sort_by = ('_timestamp',)

	def __str__(self):
		return self.message

	def __rich__(self):
		# Grey info line (tag + message), like a typical terminal's status/info output.
		# Show the message literally when it is not valid markup (a stray '[/]' or an unknown
		# style like '[e.__cause__]'), the same way Warning does, so it is neither swallowed
		# nor able to crash the renderer. The [dim] style is left open to run to end-of-line
		# (the message is the last token) rather than closed with a trailing [/], so a message
		# ending in a backslash cannot escape the '[' of that close tag and leak a literal '[/]'.
		message = self.message if rich_from_markup(self.message) is not None else _s(self.message)
		s = rf'\[[dim]INF[/]] [dim]{message}'
		return s

	def __repr__(self):
		return rich_to_ansi(self.__rich__())
