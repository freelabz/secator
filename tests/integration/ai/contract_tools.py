"""Helpers of the tool goldens in test_ai_contract.py: a table-driven web, a plugin tool, and
the rows a tool handed to the model."""
import io
from unittest import mock

from secator.ai.tools.base import BaseTool
from secator.output_types import Info, Vulnerability

from tests.integration.ai.contract import Normalizer, workspace_docs

# Rows that `Normalizer.result` already reduces to their identity fields.
REDUCED_TYPES = {'target', 'url', 'technology', 'vulnerability', 'info', 'warning', 'error', 'ai'}
# Row values that depend on how long the child ran.
TIMING_KEYS = {'elapsed', 'elapsed_human', 'findings_total'}


class FakeWeb:
	"""Answers every HTTP request of this process from a table of pages: no socket is opened.

	``pages`` maps a URL to ``(status, headers, body)``; a URL outside the table is a connection
	error. ``requested`` lists the URLs asked for, in order."""

	def __init__(self, pages):
		self.pages = pages
		self.requested = []

	def send(self, request, **kwargs):
		import requests
		from urllib3 import HTTPResponse
		self.requested.append(request.url)
		if request.url not in self.pages:
			raise requests.ConnectionError(f'no such page: {request.url}', request=request)
		status, headers, body = self.pages[request.url]
		response = requests.Response()
		response.status_code = status
		response.headers = requests.structures.CaseInsensitiveDict(headers)
		response.raw = HTTPResponse(body=io.BytesIO(body), headers=headers, status=status, preload_content=False)
		response.url = request.url
		response.request = request
		response.encoding = requests.utils.get_encoding_from_headers(response.headers)
		return response

	def installed(self):
		return mock.patch('requests.adapters.HTTPAdapter.send', self.send)


class LabProbe(BaseTool):
	"""A plugin tool: an info line, a row for the model, a finding, and a task run on its target."""
	name = 'lab_probe'
	schema = {
		'type': 'function',
		'function': {
			'name': 'lab_probe',
			'description': 'Probe one lab URL and report what answers.',
			'parameters': {
				'type': 'object',
				'properties': {
					'target': {'type': 'string', 'description': 'The URL to probe.'},
					'note': {'type': 'string', 'description': 'A note kept with the probe.'},
				},
				'required': ['target'],
			},
		},
	}

	def run(self, action, ctx):
		from secator.ai.actions import run_task_from_tool
		target = action.get('target')
		yield Info(message=f'Probing {target}')
		yield {'_type': 'lab_probe', 'target': target, 'note': action.get('note', '')}
		yield Vulnerability(name='Lab probe finding', matched_at=target, severity='info')
		yield from run_task_from_tool(ctx, 'httpx', targets=[target], description='Probe from a plugin tool')


def unregister_ai_tool(tool):
	"""Take a tool registered with ``register_ai_tool`` out of the registry again."""
	from secator.ai import tools
	if hasattr(tools, '_rebuild_registry'):
		tools.TOOLS.remove(tool)
		tools._rebuild_registry()
		return
	from secator.ai.tools import base
	base.TOOLS.remove(tool)
	for view in (base.TOOLS_BY_NAME, base.TOOLS_BY_ACTION, base.TOOL_SCHEMAS):
		for key in [k for k, v in view.items() if v is tool or k == tool.name]:
			del view[key]


def stored_ai(context, ai_type):
	"""The stored ``ai`` docs of one type in the scenario's workspace, oldest first."""
	return [d for d in workspace_docs(context) if d.get('_type') == 'ai' and d.get('ai_type') == ai_type]


def tool_rows(run, lab, *call_ids):
	"""What the model was handed for each call: its tool result, rows in full.

	The goldens reduce a row to the identity fields of a finding, which leaves little of a
	runner row or a page: here every key is kept (timing values as their type)."""
	norm = Normalizer(lab)
	out = {}
	for call_id in call_ids:
		data = run.tool_json(call_id)
		if not isinstance(data, dict) or not isinstance(data.get('results'), list):
			out[call_id] = norm.deep(data)
			continue
		out[call_id] = {**norm.deep({k: v for k, v in data.items() if k != 'results'}),
		                'results': [_row(norm, r) for r in data['results']]}
	return out


def _row(norm, row):
	if not isinstance(row, dict) or row.get('_type') in REDUCED_TYPES:
		return norm.result(row)
	row = dict(row)
	if isinstance(row.get('findings'), dict):  # how many stat items a child emits depends on its duration
		row['findings'] = {k: v for k, v in row['findings'].items() if k != 'stat'}
	return {k: f'<{type(v).__name__}>' if k in TIMING_KEYS and v is not None else norm.deep(v)
	        for k, v in sorted(row.items())}
