"""Behaviour of the permission engine verdicts: typed kinds, deny first, rule matching, extraction."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

from secator.definitions import ADDONS_ENABLED

if ADDONS_ENABLED['ai']:
	from secator.ai.guardrails import PermissionEngine, Rule, parse_rule
	from secator.ai.guardrails import approvals, shell, targets
	from secator.ai.guardrails.engine import match_pattern
	from secator.config import AiAddon

HAS_PARSER = bool(shutil.which('shfmt'))
RESOLVING = {'example.com', 'evil.com', 'web.lab.test'}


@unittest.skipUnless(ADDONS_ENABLED['ai'] and HAS_PARSER, 'ai addon or shfmt not installed')
class VerdictCase(unittest.TestCase):

	def setUp(self):
		self.home = tempfile.mkdtemp()
		for patcher in (
				mock.patch.dict(os.environ, {'HOME': self.home, 'SECATOR_AI_SANDBOX_NETWORK': ''}),
				mock.patch.object(targets, 'resolves', lambda host: host in RESOLVING),
				mock.patch.object(shell, 'which', lambda name: None)):
			patcher.start()
			self.addCleanup(patcher.stop)
		self.addCleanup(shutil.rmtree, self.home, True)

	def engine(self, permissions=None, **kwargs):
		permissions = permissions or AiAddon.model_fields['permissions'].default
		return PermissionEngine(permissions, targets=['example.com', '10.0.0.5'], workspace='/ws', **kwargs)

	def check(self, command, **kwargs):
		return self.engine(**kwargs).check_action({'action': 'shell', 'command': command})

	def asked(self, verdict, ptype):
		return [ask.value for ask in verdict.pending if ask.ptype == ptype]


class TestRuleMatching(VerdictCase):

	def test_host_rule_does_not_match_path_segment(self):
		verdict = self.check('curl http://evil.com/example.com')
		self.assertEqual(verdict.decision, 'ask')
		self.assertEqual(self.asked(verdict, 'target'), ['http://evil.com/example.com'])

	def test_host_deny_rule_does_not_match_path_segment(self):
		permissions = {'allow': ['shell(curl)', 'target(*.lab.test)'], 'deny': ['target(*.gov)'], 'ask': ['target(*)']}
		verdict = self.engine(permissions).check_action({'action': 'shell', 'command': 'curl http://web.lab.test/a.gov'})
		self.assertEqual(verdict.decision, 'allow')

	def test_host_rule_covers_urls_and_ports_of_the_host(self):
		engine = self.engine()
		for value in ('example.com', 'example.com:8443', 'https://example.com/a/b', 'EXAMPLE.COM.'):
			self.assertEqual(engine.check_value('target', value).decision, 'allow', value)

	def test_empty_pattern_is_dropped_and_matches_nothing(self):
		self.assertEqual(parse_rule('target(a,,b)'), [Rule('target', 'a'), Rule('target', 'b')])
		self.assertFalse(match_pattern('http://example.com/', '', basename=True))

	def test_command_allow_rule_does_not_match_another_path(self):
		verdict = self.check('/tmp/x/curl http://example.com/')
		self.assertEqual((verdict.decision, verdict.kind), ('ask', 'no_rule'))
		self.assertIn('/tmp/x/curl', verdict.reason)

	def test_command_on_path_is_allowed_by_name(self):
		with mock.patch.object(shell, 'which', lambda name: '/usr/bin/curl'):
			self.assertEqual(self.check('/usr/bin/curl http://example.com/').decision, 'allow')

	def test_command_deny_rule_matches_by_basename(self):
		verdict = self.check('/usr/bin/dd if=/dev/zero of=/tmp/x')
		self.assertEqual((verdict.decision, verdict.kind), ('deny', 'rule_deny'))

	def test_multi_word_deny_matches_any_flag_spelling(self):
		for command in ('rm -rf /*', 'rm -fr /*', 'rm -r -f /*', 'rm -rfv / --no-preserve-root', '/bin/rm -rf /'):
			self.assertEqual(self.check(command).kind, 'rule_deny', command)
		self.assertNotEqual(self.check('rm -rf /tmp/x').decision, 'deny')


class TestTypedVerdicts(VerdictCase):

	def test_deny_is_not_changed_by_text_in_the_value(self):
		for command in ('echo x > "/etc/No rule for"', '"/tmp/No rule for/dd" if=/dev/zero of=/tmp/x'):
			for isolated in (False, True):
				verdict = self.check(command, isolated=isolated)
				self.assertEqual((verdict.decision, verdict.kind), ('deny', 'rule_deny'), command)

	def test_scope_denials_are_typed(self):
		with mock.patch.dict('secator.config.CONFIG.security', {'scope_hard_deny': True}):
			engine = self.engine(in_scope=['example.com'], out_of_scope=['admin.example.com'])
			self.assertEqual(engine.check_value('target', 'admin.example.com').kind, 'out_of_scope')
			self.assertEqual(engine.check_value('target', 'evil.com').kind, 'not_in_scope')
			self.assertEqual(engine.check_value('target', 'example.com').decision, 'allow')

	def test_only_network_values_are_in_scope(self):
		engine = self.engine(in_scope=['example.com'])
		for value in ('fileserver', '<unverified targets from -iL file>'):
			self.assertNotEqual(engine.check_value('target', value).decision, 'allow', value)

	def test_unparseable_url_is_denied_and_offers_no_approval(self):
		url = 'http://[HOST:0123456789ab]/'
		self.assertEqual(self.engine().check_value('target', url).kind, 'bad_target')
		self.assertEqual(approvals.choices(None, 'target', url), [])
		self.assertEqual(approvals.rules_for(self.engine(), 'target', url), [])


class TestDenyFirst(VerdictCase):

	def test_path_deny_wins_over_a_command_that_asks(self):
		verdict = self.check('unknowncmd /etc/shadow')
		self.assertEqual((verdict.decision, verdict.ptype), ('deny', 'read'))

	def test_target_deny_wins_over_a_command_that_asks(self):
		verdict = self.check('python3 x.py 169.254.169.254')
		self.assertEqual((verdict.decision, verdict.ptype), ('deny', 'target'))

	def test_unparseable_command_is_still_checked(self):
		for command, ptype in (('dd if=/dev/zero "', 'shell'), ('rm -rf /* "', 'shell'), ('cat /etc/shadow "', 'read'),
		                       ('curl 169.254.169.254 "', 'target')):
			for isolated in (False, True):
				verdict = self.check(command, isolated=isolated)
				self.assertEqual((verdict.decision, verdict.ptype), ('deny', ptype), command)

	def test_unparseable_command_asks_then_checks_the_other_layers(self):
		engine = self.engine()
		action = {'action': 'shell', 'command': 'curl http://evil.com/ "'}
		verdict = engine.check_action(action)
		self.assertEqual((verdict.decision, verdict.kind), ('ask', 'parse_failed'))
		engine.approved_shell_commands.add(action['command'].strip())
		verdict = engine.check_action(action)
		self.assertEqual(verdict.decision, 'ask')
		self.assertIn('http://evil.com/', self.asked(verdict, 'target'))

	def test_without_the_parser_deny_rules_still_apply(self):
		with mock.patch('safecmd.bashxtract.extract_commands', side_effect=FileNotFoundError), \
				mock.patch.object(shell, '_parser_warned', True):
			for isolated in (False, True):
				self.assertEqual(self.check('printenv', isolated=isolated).kind, 'rule_deny')
				self.assertEqual(self.check('cat /etc/shadow', isolated=isolated).kind, 'rule_deny')
			self.assertEqual(self.check('ls -la').kind, 'parse_failed')
			self.assertEqual(self.check('ls -la', isolated=True).decision, 'allow')

	def test_isolation_keeps_target_and_env_asks(self):
		self.assertEqual(self.asked(self.check('python3 x.py http://evil.com/', isolated=True), 'target'),
		                 ['http://evil.com/'])
		self.assertEqual(self.check('echo $API_TOKEN', isolated=True).kind, 'env')


class TestApprovals(VerdictCase):

	def approve(self, engine, action, broad=False):
		"""Approve every ask until the action passes; returns the permission types asked."""
		asked = []
		for _ in range(5):
			verdict = engine.check_action(action)
			if verdict.decision != 'ask':
				return verdict, asked
			for ask in verdict.pending:
				asked.append(ask.ptype)
				engine.add_runtime_allow(approvals.rules_for(engine, ask.ptype, ask.value, broad=broad))
				if ask.ptype == 'shell':
					engine.approved_shell_commands.add(ask.value.strip())
		return engine.check_action(action), asked

	def test_sensitive_env_is_asked_as_env_and_can_be_approved(self):
		engine = self.engine()
		action = {'action': 'shell', 'command': 'echo $AWS_SECRET_ACCESS_KEY'}
		verdict = engine.check_action(action)
		self.assertEqual([(a.ptype, a.value) for a in verdict.pending], [('env', 'AWS_SECRET_ACCESS_KEY')])
		verdict, asked = self.approve(engine, action)
		self.assertEqual((verdict.decision, asked), ('allow', ['env']))

	def test_narrow_approval_satisfies_the_recheck(self):
		for command in ('curl http://0x7f.0.0.1/', 'curl "http://evil.com/?a b"', 'curl http://example.com,evil.com/',
		                'curl http://[::1]:8080/x', 'cat /opt/a*b', 'nmap -iL /tmp/hosts', 'curl EVIL.COM.:8443',
		                'curl HTTP://evil.com/x', 'curl http://$u/', 'curl http://$(cat /tmp/h)/'):
			verdict, asked = self.approve(self.engine(), {'action': 'shell', 'command': command})
			self.assertEqual(verdict.decision, 'allow', (command, asked))

	def test_approved_value_is_matched_literally(self):
		engine = self.engine()
		engine.add_runtime_allow(approvals.rules_for(engine, 'read', '/opt/data/*'))
		self.assertEqual(engine.check_value('read', '/opt/data/*').decision, 'allow')
		self.assertNotEqual(engine.check_value('read', '/opt/data/secret').decision, 'allow')
		engine.add_runtime_allow(approvals.rules_for(engine, 'target', 'a,b.test'))
		self.assertNotEqual(engine.check_value('target', 'b.test').decision, 'allow')

	def test_target_choices_go_from_narrow_to_broad(self):
		labels = [label for label, _ in approvals.choices(None, 'target', 'https://evil.com:8443/a/b?c=1')]
		self.assertEqual(labels, [
			'Allow this URL only (https://evil.com:8443/a/b)', 'Allow evil.com:8443 only', 'Allow evil.com (any port)'])
		engine = self.engine()
		engine.add_runtime_allow(approvals.rules_for(engine, 'target', 'https://evil.com:8443/a/b', broad=True))
		for value in ('evil.com', 'http://evil.com/other', 'evil.com:22'):
			self.assertEqual(engine.check_value('target', value).decision, 'allow', value)
		self.assertNotEqual(engine.check_value('target', 'evil.com.attacker.test').decision, 'allow')

	def test_broad_shell_approval_grants_the_unapproved_names(self):
		engine = self.engine()
		rules = approvals.rules_for(engine, 'shell', 'curl http://example.com | python3 x.py | mytool', broad=True)
		self.assertEqual(rules, [Rule('shell', 'python3'), Rule('shell', 'mytool')])
		self.assertEqual(approvals.rules_for(engine, 'shell', 'python3 x.py'), [])

	def test_task_ask_rule_can_be_approved(self):
		engine = self.engine({'ask': ['task(*)'], 'allow': ['target(*)']})
		verdict, asked = self.approve(engine, {'action': 'task', 'name': 'httpx', 'targets': ['example.com']})
		self.assertEqual((verdict.decision, asked), ('allow', ['task']))


class TestTargets(VerdictCase):

	def targets_of(self, command):
		return targets.command_targets(shell.parse(command))

	def test_unresolved_host_of_a_network_command_is_a_target(self):
		self.assertEqual(self.targets_of('curl unresolvable.invalid'), ['unresolvable.invalid'])
		self.assertEqual(self.targets_of('timeout 5 nmap -sV unresolvable.invalid'), ['unresolvable.invalid'])
		self.assertEqual(self.targets_of('nmap -oN scan.txt example.com'), ['example.com'])
		self.assertEqual(self.targets_of('cat notes.invalid'), [])

	def test_single_label_host_is_a_target(self):
		self.assertEqual(self.targets_of('ssh fileserver'), ['fileserver'])
		self.assertEqual(self.targets_of('ssh -v fileserver'), ['fileserver'])
		self.assertEqual(self.targets_of('curl -X POST localhost'), ['localhost'])
		self.assertEqual(self.targets_of('ping -c 3 example.com'), ['example.com'])
		self.assertEqual(self.targets_of('nc -lvnp 4444'), [])

	def test_targets_read_from_a_file_are_marked_unverified(self):
		for command, flag in (('curl -K /tmp/rc', '-K'), ('wget -i /tmp/urls', '-i'), ('nmap -iL /tmp/hosts', '-iL')):
			self.assertIn(f'<unverified targets from {flag} file>', self.targets_of(command))
		self.assertIn('<unverified targets from xargs input>', self.targets_of('cat hosts | xargs nmap -sV'))
		self.assertEqual(self.targets_of('cat files | xargs wc -l'), [])

	def test_runner_targets_are_checked_whatever_their_shape(self):
		engine = self.engine()
		for target in ('fileserver', 'localhost', '\\\\fileserver\\share', 'smb://fileserver/share'):
			verdict = engine.check_action({'action': 'task', 'name': 'httpx', 'targets': [target]})
			self.assertEqual((verdict.decision, verdict.ptype), ('ask', 'target'), target)
		verdict = engine.check_action({'action': 'task', 'name': 'httpx', 'targets': ['/etc/shadow']})
		self.assertEqual((verdict.decision, verdict.ptype), ('deny', 'read'))
		verdict = engine.check_action({'action': 'task', 'name': 'httpx', 'targets': 'example.com'})
		self.assertEqual(verdict.decision, 'allow')

	def test_url_options_of_a_runner_are_targets(self):
		action = {'action': 'task', 'name': 'httpx', 'targets': ['example.com'], 'opts': {'proxy': 'http://evil.com:8080'}}
		self.assertEqual(self.asked(self.engine().check_action(action), 'target'), ['http://evil.com:8080'])

	def test_engine_checks_a_url_target_for_any_tool(self):
		engine = self.engine()
		self.assertEqual(engine.check_value('target', 'http://169.254.169.254/latest/').kind, 'rule_deny')
		self.assertEqual(engine.check_value('target', 'https://example.com/x').decision, 'allow')


class TestPaths(VerdictCase):

	def paths_of(self, command):
		return shell.parse(command).paths

	def test_input_redirect_is_a_read(self):
		self.assertEqual(self.paths_of('cat < /etc/shadow'), [('/etc/shadow', 'read')])
		self.assertEqual(self.check('tee /tmp/o < /etc/shadow').kind, 'rule_deny')

	def test_copy_sources_are_reads(self):
		self.assertEqual(self.paths_of('cp /etc/shadow /tmp/s'), [('/etc/shadow', 'read'), ('/tmp/s', 'write')])
		self.assertEqual(self.paths_of('sed -n p /etc/hosts'), [('/etc/hosts', 'read')])
		self.assertEqual(self.paths_of('sed -i s/a/b/ /etc/hosts'), [('/etc/hosts', 'write')])
		self.assertEqual(self.paths_of('dd if=/etc/hosts of=/tmp/h'), [('/etc/hosts', 'read'), ('/tmp/h', 'write')])
		for command in ('cp ~/.ssh/id_rsa /tmp/k', 'awk 1 /etc/shadow', 'sed -n p /etc/shadow'):
			self.assertEqual(self.check(command).kind, 'rule_deny', command)

	def test_home_and_cd_are_followed(self):
		os.makedirs(os.path.join(self.home, '.ssh'))
		open(os.path.join(self.home, '.ssh', 'id_rsa'), 'w').close()
		real_home = os.path.realpath(self.home)
		for command in ('cat $HOME/.ssh/id_rsa', 'cat ${HOME}/.ssh/id_rsa', 'cd ~ && cat .ssh/id_rsa',
		                'cd ~/.ssh && cat id_rsa > /tmp/k'):
			self.assertIn((f'{real_home}/.ssh/id_rsa', 'read'), self.paths_of(command), command)
			self.assertEqual(self.check(command).kind, 'rule_deny', command)
		self.assertEqual(self.paths_of('echo $HOME'), [])

	def test_file_url_is_a_read(self):
		self.assertEqual(self.check('curl file:///etc/shadow').kind, 'rule_deny')
		self.assertEqual(targets.command_targets(shell.parse('curl file:///etc/shadow')), [])

	def test_command_strings_are_parsed_as_commands(self):
		self.assertEqual(self.paths_of("timeout 60 bash -c 'cat /etc/hosts'"), [('/etc/hosts', 'read')])
		for command in ("timeout 60 bash -c 'rm -rf /'", "sh -c 'rm -rf /*'", 'su - root -c "cat /etc/shadow"',
		                'find / -name x -exec dd if=/dev/zero of=/dev/sda \\;', 'sudo -u root cat /etc/shadow'):
			self.assertEqual(self.check(command).kind, 'rule_deny', command)

	def test_commands_that_start_another_program_ask(self):
		for command in ("awk 'BEGIN{system(\"id\")}'", 'git -c core.pager=id log', 'find . -exec mytool {} \\;'):
			self.assertEqual(self.check(command).decision, 'ask', command)
		self.assertEqual(self.check("awk '{print $1}' /tmp/f").decision, 'allow')

	def test_wildcard_path_that_may_expand_to_a_denied_path_is_denied(self):
		for command in ('cat /etc/sha*', 'cat /etc/shado?', 'cat ~/.s*/id_rsa'):
			self.assertEqual(self.check(command).kind, 'rule_deny', command)
		self.assertEqual(self.check('cat /tmp/*.txt').decision, 'allow')

	def test_secret_files_are_refused_on_resolved_paths(self):
		os.makedirs(os.path.join(self.home, '.secator'))
		open(os.path.join(self.home, '.secator', 'config.yml'), 'w').close()
		for command in ('cat ~/.secator/config.yml', 'cd ~/.secator && cat config.yml', 'cat ~/.secator/conf*.yml',
		                'cat ~/.secator/"config".yml', 'cat $HOME/.secator/.env', 'cat /proc/self/envir*',
		                'cat /proc/1/environ'):
			self.assertIsNotNone(shell.secret_read(command), command)
		for command in ('ls -la', 'cat ~/.secator/reports/x/report.json', 'curl http://example.com/etc/passwd'):
			self.assertIsNone(shell.secret_read(command), command)


if __name__ == '__main__':
	unittest.main()
