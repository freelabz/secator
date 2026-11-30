"""Tests for issue #1287: when multiple invalid targets are passed, ALL must be ignored.

Root cause was a mutate-while-iterate bug in Runner._validate_inputs: it iterated over
`self.inputs` while calling `self.inputs.remove(...)`, so removing an element shifted the
iterator and skipped the following (also-invalid) target.
"""
import unittest
from unittest import mock

from secator.decorators import task
from secator.definitions import URL
from secator.output_types import Info
from secator.runners import PythonRunner
from secator.tasks import nmap, nxc_smb


@task()
class UrlOnlyTask(PythonRunner):
    """Only accepts URL inputs; host:port targets must be rejected."""
    input_types = [URL]
    output_types = [Info]

    def yielder(self):
        for inp in self.inputs:
            yield Info(message=f"Processing {inp}")


class TestMultipleInvalidTargets(unittest.TestCase):

    def test_two_invalid_targets_both_ignored(self):
        """Both host:port targets are invalid for a URL-only task and must both be dropped."""
        runner = UrlOnlyTask(inputs=['localhost:8085', 'localhost:1090'])
        self.assertEqual(
            runner.inputs, [],
            f"Both invalid targets should be ignored, got leftover: {runner.inputs}"
        )

    def test_leading_dash_target_ignored(self):
        """A target starting with '-' would be read as an option by the tool, even if its type is supported."""
        runner = nmap(['-x', '127.0.0.1'])
        self.assertEqual(runner.inputs, ['127.0.0.1'])


class TestInternalHostNames(unittest.TestCase):
    """Names like 'dc01' are typed slug / str: they are hosts only if they resolve where the tool runs."""

    def test_resolved_name_accepted_as_host(self):
        with mock.patch('secator.runners._base.resolve_host', return_value=True) as resolve:
            self.assertEqual(nmap(['dc01', 'my_host', 'example.com.']).inputs, ['dc01', 'example.com.', 'my_host'])
            self.assertEqual(nxc_smb(['dc01:445']).inputs, ['dc01:445'])
            self.assertEqual(nmap(['dc01:445']).inputs, [])  # host:port not supported by nmap
            resolve.assert_any_call('dc01', 2, system=True)

    def test_unresolved_name_skipped(self):
        packed = ['a.test,10.0.0.1', 'a.test 10.0.0.1', 'a.test;10.0.0.1', 'a.test\n10.0.0.1']
        packed += ['a.test,evil.test/x', 'a.test 10.0.0.1/admin', 'a.test,[::1]', 'a.test,10.0.0.1~Apache 2.4.50']
        with mock.patch('secator.runners._base.resolve_host', return_value=False):
            self.assertEqual(nmap(['dc01', '10.0.0.1-20'] + packed).inputs, [])
        # Not a host name: skipped without a DNS lookup.
        with mock.patch('secator.runners._base.resolve_host', side_effect=AssertionError('DNS called')):
            self.assertEqual(nmap(packed).inputs, [])
            self.assertEqual(nxc_smb(['dc01:', 'a.test 10.0.0.1:445']).inputs, [])

    def test_dispatch_side_keeps_name_without_resolving(self):
        with mock.patch('secator.runners._base.resolve_host', side_effect=AssertionError('DNS called')):
            self.assertEqual(nmap(['dc01'], sync=False).inputs, ['dc01'])
            self.assertEqual(nmap(['scanme.test', '10.0.0.1']).inputs, ['10.0.0.1', 'scanme.test'])

    def test_resolved_name_is_scope_checked_as_host(self):
        with mock.patch('secator.runners._base.resolve_host', return_value=True):
            self.assertEqual(nmap(['dc01'], in_scope=['corp.local']).inputs, [])
            self.assertEqual(nmap(['dc01'], in_scope=['dc01']).inputs, ['dc01'])
            self.assertEqual(nmap(['dc01'], out_of_scope=['dc01']).inputs, [])
            self.assertEqual(nxc_smb(['DC01:445'], in_scope=['dc01']).inputs, ['DC01:445'])


if __name__ == '__main__':
    unittest.main()
