"""droopescan's cement override must not go through `pipx inject`.

droopescan pins cement<2.6.99, but cement 2.6.x imports the `imp` module removed in Python 3.12,
so the CLI needs cement 2.10.14 forced into its venv. Doing that with `pipx inject --force` broke
the Docker platform builds: newer pipx runs a post-inject consistency check that fails on the
deliberate conflict (`Cannot restore droopescan: it requires cement<2.6.99 ... has 2.10.14`) and
returns non-zero, aborting `secator install tools --fail-fast`. Running pip directly in the venv
with `pipx runpip` installs cement 2.10.14 the same way but only warns about the broken pin.
"""
import unittest

from secator.tasks.droopescan import droopescan


class TestDroopescanInstall(unittest.TestCase):

	def test_cement_override_stays_pinned(self):
		# The Python 3.12+ fix must remain: cement 2.10.14 forced in alongside setuptools.
		self.assertIn('cement==2.10.14', droopescan.install_cmd)
		self.assertIn('setuptools', droopescan.install_cmd)

	def test_override_uses_runpip_not_inject(self):
		# Regression: `pipx inject` aborts --fail-fast on newer pipx; `runpip` does not.
		self.assertIn('pipx runpip droopescan install', droopescan.install_cmd)
		self.assertNotIn('pipx inject', droopescan.install_cmd)


if __name__ == '__main__':
	unittest.main()
