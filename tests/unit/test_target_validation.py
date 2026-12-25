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
from secator.tasks import grype, httpx, nmap, nxc_smb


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
            task = nxc_smb(['dc01:445'])
            self.assertEqual((task.inputs, task.full_target), (['dc01'], 'dc01:445'))
            self.assertEqual(nmap(['dc01:445']).inputs, [])  # host:port not supported by nmap
            resolve.assert_any_call('dc01', 2, system=True)
            self.assertEqual(httpx(['dc01/app']).inputs, ['dc01/app'])
            self.assertEqual(nxc_smb(['dc01:1', 'dc01:65535']).inputs, ['dc01:1', 'dc01:65535'])
            self.assertEqual(nxc_smb(['dc01:0', 'dc01:65536']).inputs, [])
            self.assertEqual(nmap(['москва'], out_of_scope=['xn--80adxhks']).inputs, [])  # internal names are ASCII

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
            task = nxc_smb(['DC01:445'], in_scope=['dc01'])
            self.assertEqual((task.inputs, task.full_target), (['DC01'], 'DC01:445'))


class TestHostPathTargets(unittest.TestCase):
    """Scheme-less 'host[:port]/path' targets are web targets (host_path), scope-checked on their host."""

    def test_typing(self):
        from secator.definitions import CIDR_RANGE, HOST_PATH, STRING
        from secator.utils import autodetect_type
        for target in ['example.com/test', 'example.com:80/test', '10.0.0.1:8080/admin', '[::1]:8080/x', '[::1]/x',
                       '10.0.0.1/admin', '10.0.0.1/admin/login.php', '10.0.0.1/24x', 'example.com/?a=1',
                       'example.com:1/x', 'example.com:65535/x', 'bücher.de/x', 'münchen.example:8080/x']:
            self.assertEqual(autodetect_type(target), HOST_PATH, target)
        # Packed / free text, single-label hosts (resolved where the tool runs) and version strings stay str.
        packed = ['a.com,10.0.0.1/x', 'a.com 10.0.0.1/x', 'a.com;x/y', 'a.com~x/y', './x', 'dc01/app', 'nginx/1.8']
        packed += ['example.com:0/x', 'example.com:65536/x', 'bücher.de x/y', 'bücher.de,a.com/x']
        for target in packed:
            self.assertEqual(autodetect_type(target), STRING, target)
        self.assertNotEqual(autodetect_type('/etc/passwd'), HOST_PATH)
        self.assertNotEqual(autodetect_type('[10.0.0.1]/x'), HOST_PATH)  # only IPv6 goes in brackets
        self.assertEqual(autodetect_type('10.0.0.1/24'), CIDR_RANGE)

    def test_task_inputs(self):
        with mock.patch('secator.runners._base.resolve_host', side_effect=AssertionError('DNS called')):
            targets = ['example.com/test', '10.0.0.1:8080/admin']
            self.assertEqual(httpx(targets).inputs, sorted(targets))
            self.assertEqual(httpx(['example.com:0/x', 'example.com:65536/x']).inputs, [])
            self.assertEqual(httpx(['a.com,10.0.0.1/x', 'a.com 10.0.0.1/x']).inputs, [])
            self.assertEqual(nmap(['example.com/test']).inputs, [])
            self.assertEqual(grype(['quay.io/org/image:1.0']).inputs, ['quay.io/org/image:1.0'])  # still a str target

    def test_scope(self):
        with mock.patch('secator.runners._base.resolve_host', side_effect=AssertionError('DNS called')):
            self.assertEqual(httpx(['example.com:80/test'], in_scope=['example.com']).inputs, ['example.com:80/test'])
            self.assertEqual(httpx(['example.com:80/test'], in_scope=['other.com']).inputs, [])
            self.assertEqual(httpx(['10.0.0.1/x'], in_scope=['10.0.0.0/24']).inputs, ['10.0.0.1/x'])
            self.assertEqual(httpx(['10.0.0.1/x'], out_of_scope=['10.0.0.1']).inputs, [])
            # A Unicode host is scoped by its IDNA form, like the bare host.
            self.assertEqual(httpx(['bücher.de/x'], in_scope=['xn--bcher-kva.de']).inputs, ['bücher.de/x'])
            self.assertEqual(httpx(['münchen.example:8080/x'], out_of_scope=['xn--mnchen-3ya.example']).inputs, [])
            self.assertEqual(nxc_smb(['bücher.de:445'], out_of_scope=['xn--bcher-kva.de']).inputs, [])
            # Regex metacharacters in the path, a bracketed IPv6 host or a bad port do not bypass scope.
            targets = ['evil.com/?a=1', 'evil.com/a+b', 'evil.com/a|b', '[::1]:8080/x', 'evil.com:99999/x']
            self.assertEqual(httpx(targets, in_scope=['example.com']).inputs, [])
            self.assertEqual(httpx(targets, out_of_scope=['evil.com', '::1']).inputs, [])
        with mock.patch('secator.runners._base.resolve_host', return_value=True):
            self.assertEqual(httpx(['dc01/app'], in_scope=['corp.local']).inputs, [])
            self.assertEqual(httpx(['dc01/app'], in_scope=['dc01'], out_of_scope=['https://dc01/app']).inputs, [])
            self.assertEqual(httpx(['dc01/app'], in_scope=['dc01']).inputs, ['dc01/app'])


if __name__ == '__main__':
    unittest.main()
