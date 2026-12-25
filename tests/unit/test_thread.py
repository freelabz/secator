import unittest

from secator.output_types import Error
from secator.thread import Thread


class TestThread(unittest.TestCase):
	def test_no_target_is_a_no_op(self):
		"""Like threading.Thread, a Thread without a target does nothing and join() returns None."""
		t = Thread()
		t.start()
		self.assertIsNone(t.join(timeout=5))
		self.assertFalse(t.is_alive())

	def test_successful_target_returns_none(self):
		out = []
		t = Thread(target=lambda x, scale=1: out.append(x * scale), args=(21,), kwargs={'scale': 2})
		t.start()
		self.assertIsNone(t.join(timeout=5))
		self.assertEqual(out, [42])

	def test_failing_target_returns_error(self):
		def boom():
			raise ValueError('kaboom')

		t = Thread(target=boom)
		t.start()
		error = t.join(timeout=5)
		self.assertIsInstance(error, Error)
		self.assertEqual(error.message, 'ValueError: kaboom')
		self.assertIn('ValueError: kaboom', error.traceback)


if __name__ == '__main__':
	unittest.main()
