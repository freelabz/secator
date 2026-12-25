"""Command grammars: for each command the check models, what every option value and positional argument is.

Kinds of an argument: ``data`` (a literal), ``loose`` (role unknown: its shape decides), ``target``, ``targets``
(comma list), ``pieces`` (``:`` / ``,`` separated, hosts among them), ``resolver``, ``read``, ``write``, ``move``,
``list`` (a file of targets), ``exec`` (a program it runs), ``script`` (a command line it runs), ``ask`` (not
modelled), ``named`` (a name, or a file that is run), ``env`` (a variable passed by name), ``cwd`` (the directory
the command it runs starts in), and the positional-only ``command`` / ``fed`` (the rest is a command, given unseen
arguments for ``fed``), ``assigns`` (``NAME=value`` then a command) and ``rest`` (anything). Other kinds belong to
one command and are read by the shell module.
"""
from typing import NamedTuple

from secator.ai.guardrails.syntax import tail
from secator.config import CONFIG

FLAGS = frozenset({'here', 'nowrite', 'unmodelled', 'inplace', 'latest'})   # option kinds that take no value
PAIRS = {'data2': 'data', 'read2': 'read'}                        # option kinds taking two values -> kind of the second
STOPS = frozenset({'command', 'fed', 'assigns', 'rest', 'remote_cmd'})   # positional kinds ending the argument list
SHELLS = ('sh', 'bash', 'ash', 'dash', 'zsh')
CONTAINER_CLIS = ('docker', 'podman')
# For these a `//host/share` argument is a share; for every other command it is a local path.
UNC_CMDS = frozenset({
	'smbclient', 'impacket-smbclient', 'rpcclient', 'smbmap', 'smbget', 'smbcacls', 'nmblookup', 'enum4linux',
	'enum4linux-ng', 'crackmapexec', 'nxc', 'mount.cifs',
})
# Network tools with no grammar of their own, or whose task may not be installed: every argument is read by its shape.
_NETWORK_TOOLS = UNC_CMDS | frozenset({
	'ftp', 'tftp', 'sftp', 'mtr', 'masscan', 'rustscan', 'zmap', 'httprobe', 'dirb', 'dirsearch', 'wfuzz', 'hydra',
	'medusa', 'wpscan', 'amass', 'mysql', 'psql', 'mongosh', 'evil-winrm', 'kubectl', 'aws', 'whatweb', 'sslscan',
	'httpx', 'httpx-toolkit', 'nuclei', 'subfinder', 'naabu', 'dnsx', 'katana', 'gau', 'gospider', 'cariddi', 'dalfox',
	'arjun', 'x8', 'wafw00f', 'wpprobe', 'testssl.sh', 'ssh-audit', 'fping', 'mapcidr', 'urlfinder', 'xurlfind3r',
	'bup', 'getasn', 'jswhois', 'whoisdomain', 'h8mail', 'maigret', 'trivy', 'trufflehog', 'feroxbuster', 'ffuf',
})
# Wrappers run another command: when they do, the command checked is the one they run, not the wrapper.
EXEC_WRAPPERS = frozenset({
	'timeout', 'xargs', 'env', 'nice', 'ionice', 'nohup', 'stdbuf', 'setsid', 'sudo', 'doas', 'watch', 'time',
	'chroot', 'unbuffer', 'flock', 'runuser', 'su', 'script', 'proxychains', 'proxychains4', 'firejail', 'torsocks',
	'torify', 'unshare', 'catchsegv', 'chrt', 'taskset', 'command', 'exec', 'builtin', 'busybox', 'strace', 'ltrace',
	'eval',
})
# Commands whose path arguments are looked at, not read: a folder holding a secret may be listed.
LISTS_ONLY = frozenset({'ls', 'tree', 'stat', 'du', 'df', 'find', 'file', 'realpath', 'readlink', 'cd', 'test', '['})


class Spec(NamedTuple):
	"""How one command reads its arguments."""
	args: tuple = ('loose',)       # kind of each positional, the last one repeated
	opts: dict = {}                # option -> kind of its value
	style: str = 'cluster'         # cluster: `-abc value`, `-ovalue` | word: `-name value` | glue: word and `-nameVALUE`
	net: bool = False              # reaches the network: what it cannot place is put to the user
	last: str = ''                 # kind of the final positional, when it is a destination
	instead: frozenset = frozenset()   # options that stand in for the first positional (`grep -e PATTERN`)
	stdin: bool = False            # reads its targets from standard input when piped
	creates: bool = False          # writes into the working directory unless told where


def _spec(args='loose', style='cluster', net=False, last='', instead='', stdin=False, creates=False, **kinds):
	opts = {option: kind for kind, options in kinds.items() for option in options.split()}
	return Spec(tuple(args.split()), opts, style, net, last, frozenset(instead.split()), stdin, creates)


def _net(args='loose', **kwargs):
	return _spec(args, net=True, **kwargs)


def _named(names, spec):
	return dict.fromkeys(names.split(), spec)


_SSH = dict(read='-i', ask='-F', targets='-J', sshopt='-o')
_PING = _net('target', data='-c -i -s -t -W -w -I -p -Q -M -l -S -T -m -F -e')
_NC = _net(
	'target', data='-p -s -w -i -q -g -G -T -O -I -P -X -m --proxy-auth --proxy-type --max-conns --delay '
	'--idle-timeout --wait --source --source-port', target='-x --proxy', exec='-e --exec', script='--sh-exec',
	ask='-c --lua-exec', write='-o --output', read='--ssl-cert --ssl-key --ssl-trustfile')
_LOOKUP = _net('target resolver', data='-t -c -N -R -W -m')
_COPY = dict(last='write', write='-t --target-directory', data='-S --suffix -m --mode -o --owner -g --group')
_AWK = _spec(
	'awk read', data='-F --field-separator -v --assign', awk='-e --source', ask='-f --file -i --include -l --load',
	instead='-f --file -e --source')
_PLAIN = _spec('data')
_WRAP = _spec('command')

COMMANDS = {
	# -- network --
	'curl': _net(
		'target', data='-X --request -A --user-agent -u --user -e --referer -m --max-time --connect-timeout -w '
		'--write-out --retry --retry-delay --retry-max-time -r --range --limit-rate --max-redirs -U --proxy-user '
		'--oauth2-bearer --ciphers --local-port -z --time-cond -C --continue-at --request-target --cert-type '
		'--key-type --pass --proto --proto-default --proto-redir --data-raw --noproxy --tls-max --interface '
		'--keepalive-time --max-filesize -Y --speed-limit -y --speed-time --aws-sigv4 --mail-from --mail-rcpt '
		'--form-string',
		atfile='-d --data --data-ascii --data-binary --json -H --header --proxy-header',
		form='-F --form', urlencode='--data-urlencode', cookie='-b --cookie',
		target='-x --proxy --preproxy --socks4 --socks4a --socks5 --socks5-hostname --url --doh-url',
		pieces='--resolve --connect-to --dns-servers',
		read='--cacert --capath -E --cert --key -T --upload-file --netrc-file --crlfile --proxy-cacert --proxy-cert '
		'--proxy-key', write='-o --output -c --cookie-jar -D --dump-header --trace --trace-ascii --stderr --output-dir '
		'--libcurl --hsts --alt-svc --etag-save', list='-K --config', here='-O --remote-name --remote-name-all',
		ask='--variable --expand-data --expand-url --expand-header --expand-output --expand-json --expand-form '
		'--expand-user --unix-socket --abstract-unix-socket --engine -P --ftp-port -t --telnet-option --etag-compare'),
	'wget': _net(
		'target', creates=True, data='-U --user-agent --header --post-data --method --body-data -t --tries -T '
		'--timeout -w --wait --user --password --http-user --http-password -l --level -A --accept -R --reject -D '
		'--domains --referer -Q --quota --limit-rate --restrict-file-names --cut-dirs --progress --bind-address -X '
		'--exclude-directories -I --include-directories', target='-B --base',
		write='-O --output-document -o --output-file -a --append-output -P --directory-prefix --save-cookies '
		'--warc-file', read='--post-file --body-file --load-cookies --ca-certificate --certificate --private-key',
		list='-i --input-file', wgetrc='-e --execute', nowrite='--spider', ask='--config --use-askpass --input-metalink'),
	'dig': _net('dig', data='-p -t -c -b -y', target='-x -q', list='-f', read='-k'),
	'host': _LOOKUP,
	'nslookup': _net('target resolver', style='word'),
	'whois': _net('target', target='-h --host', data='-p --port -i -T -s -t'),
	'ping': _PING, 'ping6': _PING,
	'traceroute': _net('target', target='-g', data='-m -q -w -p -f -N -i -s -z -t -l -P -M -O --sport'),
	'nmap': _net(
		'target', style='glue', data='-p -T --script-args --top-ports --min-rate --max-rate --max-retries '
		'--host-timeout --version-intensity -e -g --source-port --data-length --ttl --scan-delay --max-scan-delay '
		'--min-parallelism --max-parallelism --min-hostgroup --max-hostgroup --min-rtt-timeout --max-rtt-timeout '
		'--initial-rtt-timeout --exclude-ports --port-ratio --mtu --spoof-mac --data --data-string --ip-options '
		'--scanflags --exclude -D -S -PS -PA -PU -PY -PO --script-timeout --stats-every --max-os-tries', named='--script',
		targets='--dns-servers --proxies -sI -b',
		list='-iL --excludefile', write='-oN -oX -oG -oA -oS -oM',
		read='--script-args-file --resume --stylesheet', ask='-iR --datadir --servicedb --versiondb',
		unmodelled='--interactive'),
	'nc': _NC, 'ncat': _NC, 'netcat': _NC,
	'telnet': _net('target', data='-l -b -e', write='-n'),
	'ssh': _net(
		'target remote_cmd', data='-p -l -c -m -b -B -D -e -I -Q -O -w -P -S', write='-E', pieces='-L -R -W', **_SSH),
	'scp': _net('remote', last='remote_w', data='-P -c -l', exec='-S', **_SSH),
	'rsync': _net(
		'remote', last='remote_w', script='-e --rsh', data='--rsync-path --exclude --include --port --timeout '
		'--bwlimit --chmod --chown -f --filter --info --max-size --min-size -B --block-size --out-format --contimeout '
		'--address', read='--files-from --exclude-from --include-from --password-file --compare-dest --copy-dest '
		'--link-dest', write='--log-file --partial-dir -T --temp-dir --backup-dir --write-batch --only-write-batch',
		ask='--read-batch --early-input --config'),
	'openssl': _net(
		'data loose', style='word', target='-connect -proxy -host', data='-servername -port -cipher -ciphersuites '
		'-alpn -starttls -name -passin -passout -pass -subj -days -newkey -sigopt -keyform -certform -inform -outform '
		'-verify -k -K -iv -S -md -iter -nameopt -verify_hostname -proxy_user -proxy_pass',
		read='-in -CAfile -CApath -cert -key -cert_chain -CAkey -CA -keyfile -sess_in -extfile -certfile -rand -kfile',
		write='-out -keyout -sess_out -writerand -keylogfile', ask='-engine -provider -provider-path -config'),
	'redis-cli': _net(
		'data', target='-h -u', data='-p -a -n --user --pass -r -i -d --pattern --sni', write='--rdb',
		read='--eval --cacert --cert --key --cacertdir', ask='--pipe'),
	'sqlmap': _net(
		target='-u --url -d --proxy --second-url --csrf-url -x --safe-url', list='-m -l -r -c --proxy-file --second-req',
		write='--output-dir -s -t --dump-file --har --tmp-dir', read='--file-write --auth-file --load-cookies',
		named='--tamper', data='--data --cookie -p --level --risk --dbms --technique -D -T -C -U --method -H --header '
		'--headers --threads --delay --timeout --retries --user-agent -A --referer --host --param-del --cookie-del '
		'--prefix --suffix --string --not-string --regexp --code --os --union-cols --union-char --union-from '
		'--file-read --file-dest --os-cmd --sql-query --answers --csrf-token --crawl --start --stop --first --last '
		'--where -v --dbms-cred --auth-type --auth-cred --skip --param-exclude --time-sec --charset --encoding '
		'--csv-del --dump-format --web-root --scope --safe-freq', ask='--eval --alert -g -z'),
	'nikto': _net(
		style='word', target='-h -host -useproxy', data='-p -port -id -Plugins -Tuning -timeout -root -vhost -Format '
		'-Display -evasion -mutate -maxtime -Pause -until -useragent -Cgidirs -Option -404code -404string',
		write='-o -output -Save', ask='-config'),
	'gobuster': _net(
		target='-u --url -d --domain --proxy -r --resolver', read='-w --wordlist -p --pattern', write='-o --output',
		data='-x --extensions -t --threads -s --status-codes -b --status-codes-blacklist -H --headers -c --cookies -U '
		'--username -P --password -a --useragent --timeout --delay -m --method --exclude-length'),
	# -- files and text --
	**_named('cat nl tac rev zcat readlink sha256sum sha1sum md5sum', _spec('read')),
	'base64': _spec('read', data='-w --wrap'),
	'strings': _spec('read', data='-n -t -e -s -T'),
	'ls': _spec('read', data='-I --ignore --hide -w -T --block-size'),
	'wc': _spec('read', read='--files0-from'),
	'stat': _spec('read', data='-c --format --printf'),
	'du': _spec('read', data='-d --max-depth -B --block-size -t --threshold --exclude', read='--files0-from -X'),
	'df': _spec('read', data='-B -t -x --output'),
	'tree': _spec('read', data='-L -P -I --charset --filelimit', write='-o'),
	'file': _spec('read', data='-F -P -e', read='-f --files-from -m --magic-file'),
	'realpath': _spec('read', read='--relative-to --relative-base'),
	'diff': _spec('read', data='-U -C -I -x --label -W', read='-X --from-file --to-file'),
	'xxd': _spec('read write', data='-c -g -l -s -o -n'),
	'head': _spec('read', data='-n -c --lines --bytes'),
	'tail': _spec('read', data='-n -c --lines --bytes -s --pid'),
	'cut': _spec('read', data='-d -f -c -b --delimiter --fields --characters --bytes --output-delimiter'),
	'sort': _spec(
		'read', data='-k --key -t --field-separator -S --buffer-size --parallel --batch-size',
		write='-o --output -T --temporary-directory', read='--files0-from --random-source', exec='--compress-program'),
	'uniq': _spec('read write', data='-f -s -w --skip-fields --skip-chars --check-chars'),
	**_named('grep egrep fgrep', _spec(
		'data read', data='-e --regexp -m --max-count -A -B -C --context --include --exclude --exclude-dir --label '
		'-d -D --binary-files', read='-f --file', instead='-e --regexp -f --file')),
	'sed': _spec(
		'sed read', sed='-e --expression', ask='-f --file', data='-l --line-length', inplace='-i --in-place',
		instead='-e --expression -f --file'),
	'awk': _AWK, 'gawk': _AWK,
	'jq': _spec(
		'jq read', data2='--arg --argjson', read2='--slurpfile --rawfile', data='--indent', read='-f --from-file -L',
		instead='-f --from-file'),
	'tee': _spec('write'),
	'mkdir': _spec('write', data='-m --mode'),
	'touch': _spec('write', data='-d --date -t', read='-r --reference'),
	**_named('rm rmdir', _spec('write')),
	**_named('chown chgrp', _spec('data write', read='--reference', instead='--reference')),
	**_named('cp install ln', _spec('read', **_COPY)),
	'mv': _spec('move', **_COPY),
	'unzip': _spec('read data', creates=True, write='-d', data='-P', nowrite='-l -t -p -Z -v -z'),
	'date': _spec('data', data='-d --date -s --set', read='-f --file -r --reference'),
	'dd': _spec('operand'),
	'tcpdump': _spec('data', write='-w', read='-r -F -V', ask='-z', data='-i -c -s -C -G -W -E -T -y -B -Q -j'),
	'ss': _spec('data', write='-D --diag', read='-F --filter'),
	**_named('echo printf true false pwd id whoami sleep which test [ uname hostname netstat tr cd :', _PLAIN),
	# -- commands that run a command --
	'timeout': _spec('data command', data='-s --signal -k --kill-after'),
	'env': _spec('assigns', data='-u --unset', cwd='-C --chdir', script='-S --split-string'),
	'sudo': _spec('assigns', data='-u --user -g --group -U -C -p -r -t -T', cwd='-D --chdir'),
	'xargs': _spec(
		'fed', read='-a --arg-file', data='-I -E --eof -n --max-args -P --max-procs -s --max-chars -L --max-lines '
		'-d --delimiter --process-slot-var'),
	'nice': _spec('command', data='-n --adjustment'),
	'ionice': _spec('command', data='-c -n -p'),
	'stdbuf': _spec('command', data='-i -o -e'),
	'watch': _spec('command', data='-n --interval'),
	'doas': _spec('command', data='-u -C'),
	'runuser': _spec('command', data='-u --user -g -G -s', script='-c --command'),
	'su': _spec('data', script='-c --command', data='-s --shell -g -G'),
	'flock': _spec('write command', script='-c --command', data='-w --timeout -E'),
	'script': _spec('write', script='-c --command'),
	'chroot': _spec('read command', data='--userspec --groups'),
	'unshare': _spec('command', data='--map-user --map-group -S -G -R --root -w --wd'),
	**_named('taskset chrt', _spec('data command')),
	**_named('strace ltrace', _spec('command', write='-o', data='-e -p -s -P -u -E -a -I -S -X -U')),
	'time': _spec('command', write='-o --output', data='-f --format'),
	**_named('proxychains proxychains4', _spec('command', read='-f')),
	**_named('nohup setsid command exec builtin busybox unbuffer catchsegv torsocks torify firejail', _WRAP),
}
# -- commands read by a handler of the shell module --
GIT_GLOBAL = _spec(
	'rest', read='-C --git-dir', write='--work-tree', gitconf='-c',
	ask='--exec-path --config-env --namespace --super-prefix --attr-source')
_GIT_LOCAL = _spec(
	'pathish', write='--output', ask='--exec -x --ext-diff --textconv -O --open-files-in-pager --run')
_GIT_SYNC = _net('repo', ask='--upload-pack --receive-pack --exec')
GIT = {
	'clone': _net(
		'target write', creates=True, data='--depth -b --branch -o --origin -j --jobs --filter --shallow-since '
		'--shallow-exclude --server-option', ask='-u --upload-pack -c --config --template --separate-git-dir '
		'--reference --reference-if-able --bundle-uri'),
	**dict.fromkeys(('fetch', 'pull', 'ls-remote'), _net('repo', ask='-u --upload-pack --exec')),
	**dict.fromkeys(('push', 'remote'), _GIT_SYNC),
	**dict.fromkeys(
		'status log diff show branch checkout switch add commit init rev-parse describe tag stash blame grep ls-files '
		'ls-tree cat-file reset restore merge rebase cherry-pick revert rm mv clean reflog shortlog version help apply '
		'format-patch archive worktree notes'.split(), _GIT_LOCAL),
}
_TAR_ASK = ('--to-command --use-compress-program -I --checkpoint-action --rsh-command --rmt-command -P '
            '--absolute-names -F --info-script --new-volume-script')
_TAR_DATA = '--exclude --strip-components --transform --wildcards -K --starting-file -N --newer'
TAR_EXTRACT = _spec(
	'data', read='-f --file -T --files-from -X --exclude-from', write='-C --directory', data=_TAR_DATA, ask=_TAR_ASK,
	nowrite='-t --list', creates=True)
TAR_CREATE = _spec(
	'read', write='-f --file', read='-C --directory -T --files-from -X --exclude-from', data=_TAR_DATA, ask=_TAR_ASK)
SECATOR = _net(
	'inputs', style='word', target='--proxy -proxy', read='-w --wordlist', data='-o -output --output -p --ports -ws '
	'--workspace -pf --profiles --driver -driver -rl --rate-limit --threads --delay -H --header --timeout -fmt')
COMMANDS['socat'] = _net('address', data='-b -t -T -lp', write='-L -W -lf')

_CONTAINER_DATA = (
	'-a --attach --annotation --arch --blkio-weight --blkio-weight-device --cap-drop --cgroup-parent '
	'--cgroups -c --cpu-shares --cpu-period --cpu-quota --cpu-rt-period --cpu-rt-runtime --cpus --cpuset-cpus '
	'--cpuset-mems --detach-keys --device-cgroup-rule --device-read-bps --device-read-iops --device-write-bps '
	'--device-write-iops --dns-option --dns-search --domainname --expose --gidmap --gpus --group-add '
	'--health-cmd --health-interval --health-retries --health-start-period --health-start-interval --health-timeout '
	'-h --hostname --hostuser --index --init-path --ip --ip6 --isolation --kernel-memory -l --label --link '
	'--link-local-ip --mac-address -m --memory --memory-reservation --memory-swap '
	'--memory-swappiness --name --net --network --network-alias --oom-score-adj --os --pidfile --pids-limit '
	'--platform --pod -p --publish --pull --requires --restart --sdnotify --secret --shm-size --stop-signal '
	'--stop-timeout --storage-opt --subgidname --subuidname --sysctl --systemd --timeout --tmpfs --tz --uidmap '
	'--ulimit --umask -u --user --variant --volume-driver -w --workdir')
_CONTAINER_ASK = ('--cap-add --device --pid --ipc --uts --userns --security-opt --volumes-from --cgroupns --runtime '
                  '--seccomp-policy --log-driver --log-opt')
_CONTAINER_RUN = _spec(
	'rest', data=_CONTAINER_DATA, ask=_CONTAINER_ASK, unmodelled='--privileged', volume='-v --volume',
	mount='--mount', env='-e --env', read='--env-file --label-file', write='--cidfile', entrypoint='--entrypoint',
	pieces='--add-host', resolver='--dns')
CONTAINER = {
	'run': _CONTAINER_RUN, 'create': _CONTAINER_RUN,
	'exec': _spec(
		'rest', data='-u --user -w --workdir --detach-keys', env='-e --env', read='--env-file', latest='-l --latest',
		unmodelled='--privileged'),
	'cp': _spec('dockerpath', last='dockerpath_w'),
	**dict.fromkeys(
		'ps images logs inspect stop rm rmi kill start restart version info top stats port pull tag network volume '
		'history diff wait pause unpause rename events'.split(), _PLAIN),
}
COMPOSE_GLOBAL = _spec(
	'rest', read='-f --file --env-file', data='-p --project-name --project-directory --profile --parallel '
	'--progress --ansi')
CONTAINER_GLOBAL = _spec(
	'rest', target='-H --host --url --remote-host', read='--config --tlscacert --tlscert --tlskey --identity',
	data='-c --context --connection -l --log-level --root --runroot --storage-driver --storage-opt --cgroup-manager '
	'--events-backend --network-cmd-path --tmpdir --module --ssh')
_LOOSE_NET = _net(style='word')
_TOOL_OUTPUT = {'-o': 'write', '--output': 'write', '-output': 'write'}


def exec_wrappers():
	"""Built-in wrappers plus the configured ones."""
	return EXEC_WRAPPERS | {str(w).strip() for w in CONFIG.addons.ai.exec_wrappers if str(w).strip()}


def spec_for(name):
	"""The grammar of a command: its own, one read from the task secator ships for it, or None."""
	if name in COMMANDS:
		return COMMANDS[name]
	if name in exec_wrappers():
		return _WRAP
	return _task_spec(name) or (_LOOSE_NET if name in _NETWORK_TOOLS else None)


def _task_spec(name):
	"""Grammar of a tool secator ships a task for: its input, list, proxy and wordlist options are the task's."""
	from secator.definitions import PROXY, WORDLIST
	from secator.loader import discover_tasks
	from secator.utils import NETWORK_TYPES
	for task in discover_tasks():
		cmd = getattr(task, 'cmd', None)  # a task run in Python has no command
		if not cmd or name not in (task.__name__, cmd.split(' ')[0]):
			continue
		opts = dict(_TOOL_OUTPUT)
		keys = getattr(task, 'opt_key_map', {})
		for flag, kind in ((task.input_flag, 'target'), (task.file_flag, 'list')):
			if isinstance(flag, str) and flag.startswith('-'):
				opts[flag] = kind
		for key, kind in ((PROXY, 'target'), (WORDLIST, 'read')):
			if isinstance(keys.get(key), str):
				opts[task.opt_prefix + keys[key]] = kind
		if isinstance(keys.get(WORDLIST), str):  # the short form these tools share
			opts['-w'] = 'read'
		net = any(t in NETWORK_TYPES for t in task.input_types or ())
		return Spec(('target' if net and task.input_flag is None else 'loose',), opts, 'word', net, stdin=net)
	return None


def arguments(words, spec):
	"""(kind, value) of every option value and positional of a command line: options as met, then positionals."""
	positional, seen, options = [], set(), True
	risky = any(kind not in ('data', 'data2') for kind in spec.opts.values())
	i = 1
	while i < len(words):
		arg = words[i]
		i += 1
		if options and arg == '--':
			options = False
		elif options and arg.startswith('-') and len(arg) > 1:
			i += yield from _option(arg, words[i:], spec, seen)
		else:
			kind = spec.args[min(len(positional) + bool(seen & spec.instead), len(spec.args) - 1)]
			if kind in STOPS:
				yield kind, words[i - 1:]
				break
			positional.append(arg)
	shift = bool(seen & spec.instead)
	for index, arg in enumerate(positional):
		kind = spec.args[min(index + shift, len(spec.args) - 1)]
		if spec.last and index == len(positional) - 1 and index > 0 and 'write' not in seen:
			kind = spec.last
		seen.add(kind)
		if kind == 'data' and risky and arg.dynamic and (arg.splits or not arg.prefix):
			kind = 'ask'  # it may expand to an option
		yield kind, arg
	if spec.creates and not seen & {'write', 'nowrite'}:
		yield 'here', ''


def _option(arg, rest, spec, seen):
	"""Yield what one option carries; return how many of the following words it uses."""
	literal = len(arg.prefix) if arg.dynamic else len(arg)

	def take(name, glued=None):
		kind = spec.opts[name]
		seen.update((name, kind))
		if len(name) > literal:
			yield 'ask', arg
			return 0
		if kind in FLAGS:
			yield kind, name
			return 0
		values = ([] if glued is None else [glued]) + list(rest)
		need = 2 if kind in PAIRS else 1
		if kind == 'ask':
			yield kind, arg
		elif len(values) >= need:
			yield PAIRS.get(kind, kind), values[need - 1]
		return need - (glued is not None)

	name, eq, value = arg.partition('=')
	if arg in spec.opts:
		return (yield from take(arg))
	if eq and name in spec.opts:
		return (yield from take(name, tail(arg, value)))
	if not arg.startswith('--') and spec.style == 'cluster':
		for j in range(1, len(arg)):
			flag = '-' + arg[j]
			if flag in spec.opts and spec.opts[flag] not in FLAGS:
				return (yield from take(flag, tail(arg, arg[j + 1:]) if arg[j + 1:] else None))
			if flag in spec.opts:
				yield from take(flag)
	elif not arg.startswith('--') and spec.style == 'glue':
		known = max((option for option in spec.opts if arg.startswith(option)), key=len, default=None)
		if known:
			return (yield from take(known, tail(arg, arg[len(known):])))
	if arg.dynamic and (not eq or len(name) >= literal):
		yield 'ask', arg
	elif eq:
		yield 'unlisted', tail(arg, value)
	return 0
