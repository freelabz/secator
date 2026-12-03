import threading
from types import SimpleNamespace

from secator.output_types import Url
from tests.unit.test_sqlite_driver import SqliteTestBase


class TestSqliteThreads(SqliteTestBase):
	"""Several threads of one process write and read through the sqlite driver at once."""

	def _in_thread(self, target, *args):
		thread = threading.Thread(target=target, args=args)
		thread.start()
		thread.join(30)
		return thread

	def test_each_thread_gets_its_own_connection(self):
		conns, both = {}, threading.Barrier(2)

		def grab(name):
			conns[name] = self.sqlite_mod.get_sqlite_conn()
			both.wait(10)

		threads = [threading.Thread(target=grab, args=(i,)) for i in range(2)]
		for t in threads:
			t.start()
		for t in threads:
			t.join(10)
		self.assertIsNot(conns[0], conns[1])
		self.assertIs(self.sqlite_mod.get_sqlite_conn(), self.sqlite_mod.get_sqlite_conn())

	def test_concurrent_writes_and_reads(self):
		from secator.query.sqlite import SqliteBackend
		n_threads, n_items, errors = 8, 40, []
		start = threading.Barrier(n_threads)

		def work(t):
			try:
				backend = SqliteBackend('ws', config={'db_path': self.db_path})
				start.wait(10)
				for i in range(n_items):
					self.sqlite_mod.update_finding(SimpleNamespace(), Url(
						url=f'http://127.0.0.1/{t}/{i}', _context={'workspace_id': 'ws'}))
					backend.count({'_type': 'url'})
			except Exception as e:
				errors.append(repr(e))

		threads = [threading.Thread(target=work, args=(t,)) for t in range(n_threads)]
		for t in threads:
			t.start()
		for t in threads:
			t.join(60)
		self.assertEqual(errors, [])
		self.assertEqual(SqliteBackend('ws', config={'db_path': self.db_path}).count({'_type': 'url'}),
		                 n_threads * n_items)

	def test_an_ended_thread_connection_is_closed_and_a_live_one_kept(self):
		mine = self.sqlite_mod.get_sqlite_conn()
		ended = self._in_thread(self.sqlite_mod.get_sqlite_conn)
		self._in_thread(self.sqlite_mod.get_sqlite_conn)  # opening prunes the ended thread's
		self.assertFalse([k for k in self.sqlite_mod._conns if k[1] is ended])
		mine.execute('SELECT 1')
		self.assertIs(self.sqlite_mod.get_sqlite_conn(), mine)
