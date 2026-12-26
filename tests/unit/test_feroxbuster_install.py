"""feroxbuster's install script download must survive a temporary HTTP error."""
import os
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from secator.config import CONFIG
from secator.tasks.feroxbuster import feroxbuster

SCRIPT_URL = 'https://raw.githubusercontent.com/epi052/feroxbuster/master/install-nix.sh'


class TestFeroxbusterInstall(unittest.TestCase):

	def run_install(self, failures):
		"""Run install_cmd against a local server that answers `failures` XML errors, then the script."""
		requests = []

		class Handler(BaseHTTPRequestHandler):
			def do_GET(self):
				requests.append(self.path)
				failed = len(requests) <= failures
				body = b'<?xml version="1.0" encoding="utf-8"?>\n<Error/>' if failed else b'echo "installed to $1"'
				self.send_response(403 if failed else 200)
				self.send_header('Content-Length', str(len(body)))
				self.end_headers()
				self.wfile.write(body)

			def log_message(self, *args):
				pass

		server = HTTPServer(('127.0.0.1', 0), Handler)
		self.addCleanup(server.server_close)
		self.addCleanup(server.shutdown)
		threading.Thread(target=server.serve_forever, daemon=True).start()
		self.assertIn(SCRIPT_URL, feroxbuster.install_cmd)
		cmd = feroxbuster.install_cmd.replace(SCRIPT_URL, f'http://127.0.0.1:{server.server_port}/')
		cmd = cmd.replace('sleep "$n"', 'sleep 0')
		with tempfile.TemporaryDirectory() as tmp:
			env = {**os.environ, 'TMPDIR': tmp, 'no_proxy': '127.0.0.1'}
			ret = subprocess.run(cmd, shell=True, capture_output=True, text=True, env=env)
			self.assertEqual(os.listdir(tmp), [], 'temporary script not removed')
		return ret, len(requests)

	def test_http_error_is_retried(self):
		ret, count = self.run_install(failures=1)
		self.assertEqual(ret.returncode, 0, ret.stderr)
		self.assertIn(f'installed to {CONFIG.dirs.bin}', ret.stdout)
		self.assertEqual(count, 2)

	def test_persistent_http_error_fails_without_running_the_page(self):
		ret, count = self.run_install(failures=10)
		self.assertNotEqual(ret.returncode, 0)
		self.assertIn('403', ret.stderr)
		self.assertNotIn('syntax error', ret.stderr)
		self.assertEqual(count, 5)


if __name__ == '__main__':
	unittest.main()
