import os
import shutil
import unittest
from unittest.mock import patch

from secator.runners._helpers import (
    run_extractors,
    fmt_extractor,
    extract_from_results,
    parse_extractor,
    process_extractor,
    get_task_folder_id
)
from secator.output_types import OutputType, Url, Vulnerability, Target, Technology
from dataclasses import dataclass, field


@dataclass
class MockOutputType(OutputType):
    """Mock OutputType for testing extractors."""
    _type = 'mock'
    field1: str = field(default='value1')
    field2: int = field(default=42)
    nested: dict = field(default_factory=lambda: {'subfield': 'nested_value'})
    _context: dict = field(default_factory=dict)


class TestExtractorFunctions(unittest.TestCase):

    def setUp(self):
        # Create some mock objects for testing
        self.mock1 = MockOutputType(field1='test1', field2=1)
        self.mock2 = MockOutputType(field1='test2', field2=2)
        self.mock3 = MockOutputType(field1='test3', field2=3)

        self.url1 = Url(url='http://example.com')
        self.url2 = Url(url='http://example.org')

        self.target1 = Target(name='localhost')

        self.vuln1 = Vulnerability(
            name='Test Vuln',
            description='Test Description',
            severity='high'
        )

        self.tech1 = Technology(match='10.0.0.1:80', product='apache httpd', version='2.4.50')
        self.tech2 = Technology(match='10.0.0.2:80', product='apache httpd', version='2.4.50')
        self.tech3 = Technology(match='10.0.0.3:80', product='nginx', version='1.21.0')
        self.tech_results = [self.tech1, self.tech2, self.tech3]

        # Test results for extractors
        self.results = [
            self.mock1, self.mock2, self.mock3,
            self.url1, self.url2,
            self.target1,
            self.vuln1
        ]
        self.ctx = self._store_ctx(self.results)
        self.tech_ctx = self._store_ctx(self.tech_results)

    def _store_ctx(self, findings, **extra):
        """Persist findings to a run-scoped json store and return a ctx that queries it (the
        in-memory extractor path was removed; process_extractor reads only the store)."""
        import json
        import tempfile
        from pathlib import Path
        d = Path(tempfile.mkdtemp())
        with open(d / 'results.ndjson', 'w') as fh:
            for i, item in enumerate(findings):
                rec = item.toDict() if hasattr(item, 'toDict') else dict(item)
                rec.setdefault('_type', getattr(item, '_type', None))  # test mocks set _type as a class var
                if not rec.get('_uuid'):
                    rec['_uuid'] = f'test-uuid-{i}'  # unique: the read path dedups by _uuid
                fh.write(json.dumps(rec, default=str) + '\n')
        ctx = {'drivers': ['json'], 'workspace_id': 'ws', 'workspace_name': 'ws', 'report_dir': str(d)}
        ctx.update(extra)
        return ctx

    def test_parse_extractor_string(self):
        """Test parsing extractor from string format."""
        # Test valid string format
        result = parse_extractor('mock.field1')
        self.assertEqual(result, ('mock', 'field1', None, None))

        # Test invalid string format
        result = parse_extractor('invalid_format')
        self.assertIsNone(result)

        # Test empty string
        result = parse_extractor('')
        self.assertIsNone(result)

    def test_parse_extractor_dict(self):
        """Test parsing extractor from dict format."""
        # Test with all fields
        extractor = {
            'type': 'mock',
            'field': 'field1',
            'condition': 'item.field2 > 1'
        }
        result = parse_extractor(extractor)
        self.assertEqual(result, ('mock', 'field1', 'item.field2 > 1', None))

        # Test with minimal fields
        extractor = {
            'type': 'mock'
        }
        result = parse_extractor(extractor)
        self.assertEqual(result, ('mock', None, None, None))

    def test_parse_extractor_dict_with_group_by(self):
        """Test parsing extractor dict with group_by field."""
        extractor = {
            'type': 'mock',
            'field': '{field1}~{field2}',
            'condition': 'item.field2 > 1',
            'group_by': '{field2}',
        }
        result = parse_extractor(extractor)
        self.assertEqual(result, ('mock', '{field1}~{field2}', 'item.field2 > 1', '{field2}'))

    def test_parse_extractor_dict_without_group_by(self):
        """Test that group_by defaults to None when absent."""
        extractor = {'type': 'mock', 'field': 'field1'}
        result = parse_extractor(extractor)
        self.assertEqual(result, ('mock', 'field1', None, None))

    def test_fmt_extractor(self):
        """Test formatting extractors for display."""
        # Test string format
        result = fmt_extractor('mock.field1')
        self.assertEqual(result, '<DYNAMIC(mock.field1)>')

        # Test dict format with condition
        extractor = {
            'type': 'mock',
            'field': 'field1',
            'condition': 'item.field2 > 1'
        }
        result = fmt_extractor(extractor)
        self.assertEqual(result, '<DYNAMIC(mock.field1 if item.field2 > 1)>')

        # Test invalid extractor
        result = fmt_extractor('invalid_format')
        self.assertEqual(result, '<DYNAMIC[INVALID_EXTRACTOR]>')

    def test_process_extractor_type_filter(self):
        """Test process_extractor filtering by type."""
        # Extract only mock types
        result = process_extractor([], 'mock.field1', ctx=self.ctx)
        self.assertEqual(len(result), 3)
        self.assertEqual(result, ['test1', 'test2', 'test3'])

        # Extract only url types
        result = process_extractor([], 'url.url', ctx=self.ctx)
        self.assertEqual(len(result), 2)
        self.assertEqual(result, ['http://example.com', 'http://example.org'])

    def test_process_extractor_with_condition(self):
        """Test process_extractor with conditions."""
        # Extract mock types with field2 > 1
        extractor = {
            'type': 'mock',
            'field': 'field1',
            'condition': 'item.field2 > 1'
        }
        result = process_extractor([], extractor, ctx=self.ctx)
        self.assertEqual(len(result), 2)  # mock2 and mock3 meet condition
        self.assertEqual(result, ['test2', 'test3'])

        # Combined AND condition over finding fields.
        extractor = {'type': 'mock', 'field': 'field1', 'condition': "item.field1 == 'test1' and item.field2 == 1"}
        self.assertEqual(process_extractor([], extractor, ctx=self.ctx), ['test1'])

        # `len(<field>)` is no longer supported (Mongo can't express it without $expr; no shipped
        # config uses it). It must RAISE explicitly, never silently match-all/none.
        with self.assertRaises(ValueError):
            process_extractor([], {'type': 'mock', 'field': 'field1', 'condition': 'len(item.field1) > 3'}, ctx=self.ctx)  # noqa: E501

    def test_process_extractor_with_nested_condition(self):
        """Test process_extractor with nested dict field access in conditions (dot notation)."""
        # Test dot notation access on nested dict field (the original bug)
        extractor = {
            'type': 'mock',
            'field': 'field1',
            'condition': "mock.nested.subfield == 'nested_value'"
        }
        result = process_extractor([], extractor, ctx=self.ctx)
        self.assertEqual(len(result), 3)
        self.assertEqual(result, ['test1', 'test2', 'test3'])

        # Test dot notation with combined condition
        extractor = {
            'type': 'mock',
            'field': 'field1',
            'condition': "mock.nested.subfield == 'nested_value' and mock.field2 == 1"
        }
        result = process_extractor([], extractor, ctx=self.ctx)
        self.assertEqual(len(result), 1)
        self.assertEqual(result, ['test1'])

        # Test that non-matching nested value returns no results
        extractor = {
            'type': 'mock',
            'field': 'field1',
            'condition': "mock.nested.subfield == 'no_such_value'"
        }
        result = process_extractor([], extractor, ctx=self.ctx)
        self.assertEqual(result, [])

    def test_process_extractor_with_formatted_field(self):
        """Test process_extractor with formatted fields."""
        # Test already formatted field
        extractor = {
            'type': 'mock',
            'field': '{field1}_{field2}'
        }
        result = process_extractor([], extractor, ctx=self.ctx)
        self.assertEqual(result, ['test1_1', 'test2_2', 'test3_3'])

        # Test field that needs formatting
        extractor = {
            'type': 'mock',
            'field': 'field1'
        }
        result = process_extractor([], extractor, ctx=self.ctx)
        self.assertEqual(result, ['test1', 'test2', 'test3'])

        # Test nested field access with dot notation
        extractor = {
            'type': 'mock',
            'field': '{nested.subfield}'
        }
        result = process_extractor([], extractor, ctx=self.ctx)
        self.assertEqual(result, ['nested_value', 'nested_value', 'nested_value'])

        # Test nested field without braces
        extractor = {
            'type': 'mock',
            'field': 'nested.subfield'
        }
        result = process_extractor([], extractor, ctx=self.ctx)
        self.assertEqual(result, ['nested_value', 'nested_value', 'nested_value'])

        # Test that missing nested key yields empty string, which is filtered from results
        extractor = {
            'type': 'mock',
            'field': '{nested.nonexistent}'
        }
        result = process_extractor([], extractor, ctx=self.ctx)
        self.assertEqual(result, [])

    def test_process_extractor_group_by_combines_hosts(self):
        """group_by groups items by key and joins matched_at values with comma."""
        extractor = {
            'type': 'technology',
            'field': '{match}~{product} {version}',
            'condition': 'item.version',
            'group_by': '{product} {version}',
        }
        result = process_extractor([], extractor, ctx=self.tech_ctx)
        self.assertEqual(len(result), 2)
        self.assertIn('10.0.0.1:80,10.0.0.2:80~Apache HTTP Server 2.4.50', result)
        self.assertIn('10.0.0.3:80~nginx 1.21.0', result)

    def test_process_extractor_group_by_single_item(self):
        """group_by with one item per group produces normal ~ format."""
        extractor = {
            'type': 'technology',
            'field': '{match}~{product} {version}',
            'condition': 'item.version',
            'group_by': '{product} {version}',
        }
        result = process_extractor([], extractor, ctx=self._store_ctx([self.tech3]))
        self.assertEqual(result, ['10.0.0.3:80~nginx 1.21.0'])

    def test_process_extractor_without_group_by_unchanged(self):
        """Without group_by, process_extractor behaves exactly as before."""
        extractor = {
            'type': 'technology',
            'field': '{match}~{product} {version}',
            'condition': 'item.version',
        }
        result = process_extractor([], extractor, ctx=self.tech_ctx)
        self.assertEqual(len(result), 3)
        self.assertIn('10.0.0.1:80~Apache HTTP Server 2.4.50', result)
        self.assertIn('10.0.0.2:80~Apache HTTP Server 2.4.50', result)
        self.assertIn('10.0.0.3:80~nginx 1.21.0', result)

    def test_fmt_extractor_with_group_by(self):
        """fmt_extractor includes group_by in display string."""
        extractor = {
            'type': 'mock',
            'field': '{field1}~{field2}',
            'condition': 'item.field2 > 1',
            'group_by': '{field2}',
        }
        result = fmt_extractor(extractor)
        self.assertEqual(result, '<DYNAMIC(mock.{field1}~{field2} if item.field2 > 1 group_by {field2})>')

    def test_extract_from_results(self):
        """Test extract_from_results function."""
        # Test single extractor
        results, errors = extract_from_results([], 'mock.field1', ctx=self.ctx)
        self.assertEqual(results, ['test1', 'test2', 'test3'])
        self.assertEqual(errors, [])

        # Test multiple extractors
        extractors = ['mock.field1', 'url.url']
        results, errors = extract_from_results([], extractors, ctx=self.ctx)
        self.assertEqual(len(results), 5)  # 3 mock + 2 url
        self.assertEqual(errors, [])

        # Test with failing extractor
        # with patch('secator.runners._helpers.process_extractor', side_effect=Exception('Test error')):
        #     results, errors = extract_from_results([], 'mock.field1', ctx=self.ctx)
        #     self.assertEqual(results, [])
        #     self.assertEqual(len(errors), 1)
        #     self.assertIsInstance(errors[0], Error)
        #     self.assertEqual(errors[0].message, 'Exception: Test error')

    @patch('secator.runners._helpers.deduplicate', side_effect=lambda x: x)  # Mock deduplicate to pass through
    def test_run_extractors(self, mock_deduplicate):
        """Test run_extractors function."""
        # Setup test options with extractors
        opts = {
            'targets_': ['mock.field1'],
            'other_': ['url.url']
        }

        # Test normal extraction
        inputs, updated_opts, errors = run_extractors([], opts, ctx=self.ctx)
        self.assertEqual(inputs, ['test1', 'test2', 'test3'])
        self.assertEqual(updated_opts['other'], ['http://example.com', 'http://example.org'])
        self.assertEqual(errors, [])

        # Test dry run mode
        inputs, updated_opts, errors = run_extractors(self.results, opts, dry_run=True)
        self.assertEqual(inputs, ['<DYNAMIC(mock.field1)>'])
        self.assertEqual(updated_opts['other'], ['<DYNAMIC(url.url)>'])
        self.assertEqual(errors, [])

    def test_run_extractors_out_of_scope_emits_warning(self):
        """An out-of-scope target is dropped AND surfaces a Warning naming it."""
        from secator.output_types import Warning
        opts = {'in_scope': ['acme.test', '*.acme.test']}
        inputs = ['app.acme.test', 'evil.attacker.test']
        kept, _opts, messages = run_extractors([], opts, inputs=inputs)
        self.assertEqual(kept, ['app.acme.test'])
        warnings = [m for m in messages if isinstance(m, Warning)]
        self.assertEqual(len(warnings), 1)
        self.assertIn('evil.attacker.test', warnings[0].message)
        # No scope opts -> allow-all -> no warning.
        kept, _opts, messages = run_extractors([], {}, inputs=inputs)
        self.assertEqual(sorted(kept), sorted(inputs))
        self.assertEqual([m for m in messages if isinstance(m, Warning)], [])

    def test_run_extractors_scope_checks_each_host_of_a_target(self):
        """A target listing several hosts is dropped if any of them is out of scope."""
        packed = ['a.test,10.0.0.1', 'a.test 10.0.0.1', 'a.test;10.0.0.1', 'a.test\n10.0.0.1']
        packed += ['a.test,evil.test/x', 'a.test 10.0.0.1/admin', 'a.test,[::1]', 'a.test,10.0.0.1~Apache 2.4.50']
        harmless = ['a.test,a.test~nginx 1', 'apache 2.4.49', 'nginx 1', 'http://a.test/?x=1,2']
        for opts in ({'in_scope': ['a.test']}, {'out_of_scope': ['10.0.0.1', 'evil.test', '::1']}):
            kept, _opts, _messages = run_extractors([], opts, inputs=packed + harmless)
            self.assertEqual(kept, harmless, opts)

    def test_run_extractors_with_group_by(self):
        """Full pipeline: Technology items → grouped search_vulns inputs via group_by extractor."""
        tech1 = Technology(match='10.0.0.1:80', product='apache httpd', version='2.4.50')
        tech2 = Technology(match='10.0.0.2:80', product='apache httpd', version='2.4.50')
        tech3 = Technology(match='10.0.0.3:80', product='nginx', version='1.21.0')
        results = [tech1, tech2, tech3]

        opts = {
            'targets_': [
                {
                    'type': 'technology',
                    'field': '{match}~{product} {version}',
                    'condition': 'item.version',
                    'group_by': '{product} {version}',
                }
            ]
        }

        inputs, _updated_opts, errors = run_extractors([], opts, ctx=self._store_ctx(results))
        self.assertEqual(errors, [])
        self.assertEqual(len(inputs), 2)  # 2 unique services
        apache_input = next(i for i in inputs if 'Apache' in i)
        self.assertIn('10.0.0.1:80', apache_input.split('~')[0])
        self.assertIn('10.0.0.2:80', apache_input.split('~')[0])
        self.assertEqual(apache_input.split('~')[1], 'Apache HTTP Server 2.4.50')
        nginx_input = next(i for i in inputs if 'nginx' in i)
        self.assertEqual(nginx_input, '10.0.0.3:80~nginx 1.21.0')

    def test_search_vulns_workflow_extractors_prefer_cpe(self):
        """The search_vulns extractors of the recon workflows query by CPE when the Technology has
        one, by `product version` otherwise, never both, and skip versionless technologies."""
        import yaml
        import secator
        base = os.path.join(os.path.dirname(secator.__file__), 'configs', 'workflows')
        with open(os.path.join(base, 'host_recon.yaml')) as fh:
            host_recon = yaml.safe_load(fh)
        with open(os.path.join(base, 'subdomain_recon.yaml')) as fh:
            subdomain_recon = yaml.safe_load(fh)
        iis = 'cpe:2.3:a:microsoft:internet_information_services:8.5:*:*:*:*:*:*:*'
        nginx = 'cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*'
        results = [
            # Server header: CPE built from the catalog key.
            Technology(match='http://10.0.0.1', product='Microsoft-IIS/8.5'),
            # nmap: same product, its own CPE 2.2 -> grouped with the one above.
            Technology(match='10.0.0.2:80', product='Microsoft IIS httpd', version='8.5',
                       extra_data={'cpe': ['cpe:/a:microsoft:internet_information_services:8.5']}),
            Technology(match='10.0.0.3:80', product='nginx', version='1.18.0',
                       extra_data={'cpe': ['cpe:/a:igor_sysoev:nginx:1.18.0']}),
            # Not in the catalog, no CPE: free text.
            Technology(match='10.0.0.4:80', product='Acme Widget', version='1.0'),
            # No version: not queried at all.
            Technology(match='10.0.0.5:80', product='nginx'),
        ]
        ctx = self._store_ctx(results)
        for targets in (
            host_recon['tasks']['_group/vuln']['search_vulns']['targets_'],
            subdomain_recon['tasks']['search_vulns']['targets_'],
        ):
            techs = [t for t in targets if t['type'] == 'technology']
            inputs, _opts, errors = run_extractors([], {'targets_': techs}, ctx=ctx)
            self.assertEqual(errors, [])
            by_query = {i.split('~', 1)[1]: set(i.split('~', 1)[0].split(',')) for i in inputs}
            self.assertEqual(by_query, {
                iis: {'http://10.0.0.1', '10.0.0.2:80'},
                nginx: {'10.0.0.3:80'},
                'Acme Widget 1.0': {'10.0.0.4:80'},
            })

    def test_get_task_folder_id(self):
        """Atomic, race-free, back-compatible folder-id allocation."""
        import tempfile
        import threading

        # Empty directory (or one that doesn't exist yet) -> starts at 0, then increments.
        d = tempfile.mkdtemp()
        os.rmdir(d)  # non-existent path: created on demand
        self.assertEqual(get_task_folder_id(d), 0)
        self.assertEqual(get_task_folder_id(d), 1)
        shutil.rmtree(d, ignore_errors=True)

        # Back-compat: seed from pre-existing integer-named folders (created before .next_id),
        # ignoring non-numeric names and non-directories.
        d = tempfile.mkdtemp()
        for name in ('1', '3', '2', 'not_a_number'):
            os.mkdir(os.path.join(d, name))
        open(os.path.join(d, '5'), 'w').close()  # a file named '5' is not a dir -> ignored
        self.assertEqual(get_task_folder_id(d), 4)  # max integer dir (3) + 1
        shutil.rmtree(d, ignore_errors=True)

        # Race-free under concurrency: N threads must get N unique, dense ids (0..N-1).
        d = tempfile.mkdtemp()
        ids, lock = [], threading.Lock()

        def claim():
            i = get_task_folder_id(d)
            with lock:
                ids.append(i)

        threads = [threading.Thread(target=claim) for _ in range(100)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sorted(ids), list(range(100)))  # unique + dense, no collisions
        shutil.rmtree(d, ignore_errors=True)


class TestLoadOutputTypes(unittest.TestCase):
    """Rehydration of store query docs (dicts) into OutputType objects for the run-scope
    backfill that assembles self.results from the store (Step 4)."""

    def test_loads_dicts_by_type_and_keeps_uuid(self):
        from secator.output_types._base import load_output_types
        docs = [
            {'_type': 'url', 'url': 'http://x/a', '_uuid': 'u1'},
            {'_type': 'vulnerability', 'name': 'CVE-1', '_id': 'm2'},  # mongodb-style id
        ]
        out = list(load_output_types(docs))
        self.assertEqual([type(o).__name__ for o in out], ['Url', 'Vulnerability'])
        self.assertEqual(out[0].url, 'http://x/a')
        self.assertEqual(out[0]._uuid, 'u1')
        self.assertEqual(out[1]._uuid, 'm2')  # falls back to _id

    def test_passes_through_output_type_and_skips_unknown(self):
        from secator.output_types._base import load_output_types
        existing = Url(url='http://y/b', _context={'workspace_id': 'ws'})
        out = list(load_output_types([existing, {'_type': 'nope'}, 'garbage', 42]))
        self.assertEqual(out, [existing])


if __name__ == '__main__':
    unittest.main()
