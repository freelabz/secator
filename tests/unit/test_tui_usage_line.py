"""The subagent usage line under a handback: tokens, cached share and cost."""
import unittest

from secator.tui.widgets import _usage_line


class TestUsageLine(unittest.TestCase):

	def test_nothing_billed(self):
		self.assertIsNone(_usage_line({}))
		self.assertIsNone(_usage_line({"tokens": 0, "cost": 0.0}))

	def test_tokens_and_cost(self):
		line = _usage_line({"tokens": 1200, "prompt_tokens": 1000, "cost": 0.0123}).plain
		self.assertEqual(line, "subagent usage: 1,200 tokens · $0.0123")

	def test_cached_share_of_input(self):
		line = _usage_line({"tokens": 12000, "prompt_tokens": 10000, "cached_tokens": 7600, "cost": 0.01}).plain
		self.assertEqual(line, "subagent usage: 12,000 tokens (7,600 cached, 76% of input) · $0.0100")

	def test_malformed_values_count_zero(self):
		line = _usage_line({"tokens": "x", "cost": 0.5, "cached_tokens": None}).plain
		self.assertEqual(line, "subagent usage: $0.5000")


if __name__ == '__main__':
	unittest.main()
