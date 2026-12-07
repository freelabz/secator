import distro
import errno
import getpass
import os
import platform
import re
import shlex
import shutil
import sys
import tarfile
import zipfile
import io
import time

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from functools import cache
from pathlib import Path

import json

from rich.table import Table

from secator.config import CONFIG
from secator.cve_names import CVE_NAMES_FILENAME, cve_names_path
from secator.definitions import IN_WORKER, OPT_NOT_SUPPORTED, VERSION
from secator.kev import KEV_FILENAME, get_kev_sha
from secator.output_types import Info, Warning, Error
from secator.rich import console
from secator.runners import Command
from secator.requests import get_session, requests
from secator.utils import debug, get_versions_from_string


# Transient network failures reported by `go install` / `go get` (module proxy or checksum DB).
GO_NETWORK_ERROR = re.compile(
	r'stream error|INTERNAL_ERROR|TLS handshake timeout|i/o timeout|connection reset by peer|'
	r'connection refused|unexpected EOF|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout'
)


class InstallerStatus(Enum):
	SUCCESS = 'SUCCESS'
	INSTALL_FAILED = 'INSTALL_FAILED'
	INSTALL_NOT_SUPPORTED = 'INSTALL_NOT_SUPPORTED'
	INSTALL_SKIPPED_OK = 'INSTALL_SKIPPED_OK'
	INSTALL_VERSION_NOT_SPECIFIED = 'INSTALL_VERSION_NOT_SPECIFIED'
	GITHUB_LATEST_RELEASE_NOT_FOUND = 'GITHUB_LATEST_RELEASE_NOT_FOUND'
	GITHUB_RELEASE_NOT_FOUND = 'RELEASE_NOT_FOUND'
	GITHUB_RELEASE_UNMATCHED_DISTRIBUTION = 'RELEASE_UNMATCHED_DISTRIBUTION'
	GITHUB_RELEASE_FAILED_DOWNLOAD = 'GITHUB_RELEASE_FAILED_DOWNLOAD'
	GITHUB_BINARY_NOT_FOUND_IN_ARCHIVE = 'GITHUB_BINARY_NOT_FOUND_IN_ARCHIVE'
	BINARY_NOT_FOUND = 'BINARY_NOT_FOUND'
	UNKNOWN_DISTRIBUTION = 'UNKNOWN_DISTRIBUTION'
	UNKNOWN = 'UNKNOWN'

	def is_ok(self):
		return self.value in ['SUCCESS', 'INSTALL_SKIPPED_OK']


@dataclass
class Distribution:
	name: str
	system: str
	pm_name: str
	pm_installer: str
	pm_finalizer: str


class ToolInstaller:
	status = InstallerStatus

	@classmethod
	def install(cls, tool_cls):
		name = tool_cls.__name__
		console.print(Info(message=f'[bold yellow]:wrench: Installing {name} ...[/]'))
		status = InstallerStatus.UNKNOWN
		has_cmd = bool(getattr(tool_cls, 'cmd', None))  # a generic task (cmd='') has no tool to install

		# For non-Command tasks (e.g. PythonRunner), only proceed if they have an install method
		if not has_cmd and not getattr(tool_cls, 'install_cmd', None) and not getattr(tool_cls, 'pypi_dependencies', None):
			return InstallerStatus.INSTALL_SKIPPED_OK

		# Fail if not supported
		if not any(_ for _ in [
			tool_cls.install_pre,
			tool_cls.github_handle,
			tool_cls.install_cmd,
			tool_cls.install_post,
			getattr(tool_cls, 'pypi_dependencies', None)]):
			return InstallerStatus.INSTALL_NOT_SUPPORTED

		# Check PATH (only relevant for Command-based tasks that install binaries)
		if has_cmd:
			path_var = os.environ.get('PATH', '')
			if str(CONFIG.dirs.bin) not in path_var:
				console.print(Warning(message=f'Bin directory {CONFIG.dirs.bin} not found in PATH ! Binaries installed by secator will not work'))  # noqa: E501
				console.print(Warning(message=f'Run "export PATH=$PATH:{CONFIG.dirs.bin}" to add the binaries to your PATH'))

		# Install pre-required packages
		if tool_cls.install_pre:
			status = PackageInstaller.install(tool_cls.install_pre)
			if not status.is_ok():
				cls.print_status(status, name)
				return status

		# Install PyPI packages
		pypi_dependencies = getattr(tool_cls, 'pypi_dependencies', None)
		if pypi_dependencies:
			status = PipInstaller.install(pypi_dependencies)
			if not status.is_ok():
				cls.print_status(status, name)
				return status

		# Get custom binary name if specified
		target_binary_name = getattr(tool_cls, 'install_binary_name', None)
		binary_name = tool_cls.__name__ if target_binary_name else (
			tool_cls.cmd.split(' ')[0] if has_cmd else tool_cls.__name__
		)

		# Install binaries from GH
		gh_status = InstallerStatus.UNKNOWN
		install_ignore_bin = get_distro_config().name in tool_cls.install_ignore_bin
		if tool_cls.github_handle and tool_cls.install_github_bin and not CONFIG.security.force_source_install and not install_ignore_bin:  # noqa: E501
			gh_status = GithubInstaller.install(
				tool_cls.github_handle,
				version=tool_cls.install_version or 'latest',
				version_prefix=tool_cls.install_github_version_prefix,
				target_binary_name=target_binary_name
			)
			status = gh_status

		# Install from source
		if not gh_status.is_ok():
			# Install pre-required packages
			if tool_cls.install_cmd_pre:
				status = PackageInstaller.install(tool_cls.install_cmd_pre)
				if not status.is_ok():
					cls.print_status(status, name)
					return status
			if not tool_cls.install_cmd:
				status = InstallerStatus.INSTALL_SKIPPED_OK
			else:
				status = SourceInstaller.install(
					tool_cls.install_cmd,
					tool_cls.install_version,
					binary_name=binary_name if has_cmd else None,
					target_binary_name=target_binary_name
				)
				if not status.is_ok():
					cls.print_status(status, name)
					return status

		# Install post commands
		if tool_cls.install_post:
			post_status = SourceInstaller.install(tool_cls.install_post)
			if not post_status.is_ok():
				cls.print_status(post_status, name)
				return post_status

		cls.print_status(status, name)
		return status

	@classmethod
	def print_status(cls, status, name):
		if status.is_ok():
			console.print(Info(message=f'{name} installed successfully!'))
		elif status == InstallerStatus.INSTALL_NOT_SUPPORTED:
			console.print(Error(message=f'{name} install is not supported yet. Please install manually'))
		else:
			console.print(Error(message=f'Failed to install {name}: {status}'))


class PackageInstaller:
	"""Install system packages."""

	@classmethod
	def install(cls, config):
		"""Install packages using the correct package manager based on the distribution.

		Args:
			config (dict): A dict of package managers as keys and a list of package names as values.

		Returns:
			InstallerStatus: installer status.
		"""
		# Init status
		distribution = get_distro_config()
		if not distribution.pm_installer:
			return InstallerStatus.UNKNOWN_DISTRIBUTION

		console.print(
			Info(message=f'Detected distribution "{distribution.name}", using package manager "{distribution.pm_name}"'))

		# Construct package list
		pkg_list = []
		for managers, packages in config.items():
			if distribution.pm_name in managers.split("|") or managers == '*':
				pkg_list.extend(packages)
				break

		# Installer cmd
		cmd = distribution.pm_installer
		if CONFIG.security.auto_install_commands and IN_WORKER:
			cmd = f'flock /tmp/install.lock {cmd}'
		if getpass.getuser() != 'root':
			cmd = f'sudo {cmd}'

		if pkg_list:
			pkg_str = ''
			for pkg in pkg_list:
				if ':' in pkg:
					pdistro, pkg = pkg.split(':')
					if pdistro != distribution.name:
						continue
				pkg_str += f'{pkg} '
			console.print(Info(message=f'Installing packages {pkg_str}'))
			status = SourceInstaller.install(f'{cmd} {pkg_str}', install_prereqs=False)
			if not status.is_ok():
				return status
		return InstallerStatus.SUCCESS


class PipInstaller:
	"""Install Python packages via pip."""

	@classmethod
	def install(cls, packages):
		"""Install packages using the current Python's pip.

		Args:
			packages (list): List of package specifications to install (e.g. ['pandas', 'numpy>=1.0']).

		Returns:
			InstallerStatus: installer status.
		"""
		quoted = ' '.join(shlex.quote(pkg) for pkg in packages)
		cmd = f'{sys.executable} -m pip install {quoted}'
		console.print(Info(message=f'Installing PyPI packages: {quoted}'))
		return SourceInstaller.install(cmd, install_prereqs=False)


class SourceInstaller:
	"""Install a tool from source."""

	@classmethod
	def _get_bin_path(cls, install_cmd, binary_name, target_binary_name=None):
		"""Get the binary path from the installation command.
		Outputs a warning if the binary is not in PATH. If not found, returns the default binary path.

		Args:
			install_cmd (str): The installation command being executed.
			binary_name (str): The name of the binary to search for.
			target_binary_name (str, optional): Custom binary name to use instead of repo name.

		Returns:
			str: The binary path. None if not found.
		"""
		path_var = os.environ.get('PATH', '')
		path_entries = path_var.split(os.pathsep)
		home = os.path.expanduser('~')
		bin_path = CONFIG.dirs.bin / binary_name

		# Check for go install (use word boundaries to avoid matching "cargo install")
		if install_cmd.startswith('go install') or install_cmd.startswith('go get') or \
		   ' go install' in install_cmd or ' go get' in install_cmd:
			gobin = os.environ.get('GOBIN')
			if gobin:
				if gobin not in path_entries:
					console.print(Warning(message=f'GOBIN directory {gobin} not found in PATH ! Go binaries will not work'))  # noqa: E501
					console.print(Warning(message=f'Run "export PATH=$PATH:{gobin}" to add the binaries to your PATH'))
				bin_path = os.path.join(gobin, binary_name)
			else:
				default_go_bin = os.path.join(home, 'go', 'bin')
				if default_go_bin not in path_entries:
					console.print(Warning(message=f'GOBIN default directory {default_go_bin} not found in PATH ! Go binaries will not work'))  # noqa: E501
					console.print(Warning(message=f'Run "export PATH=$PATH:{default_go_bin}" to add the binaries to your PATH'))
				bin_path = os.path.join(default_go_bin, binary_name)

		# Check for cargo install
		elif 'cargo install' in install_cmd:
			cargo_home = os.environ.get('CARGO_HOME')
			if cargo_home:
				cargo_bin = os.path.join(cargo_home, 'bin')
				if cargo_bin not in path_entries:
					console.print(Warning(message=f'CARGO_HOME/bin directory {cargo_bin} not found in PATH ! Cargo binaries will not work'))  # noqa: E501
					console.print(Warning(message=f'Run "export PATH=$PATH:{cargo_bin}" to add the binaries to your PATH'))
				bin_path = os.path.join(cargo_bin, binary_name)
			else:
				default_cargo_bin = os.path.join(home, '.cargo', 'bin')
				if default_cargo_bin not in path_entries:
					console.print(Warning(message=f'Cargo bin directory {default_cargo_bin} not found in PATH ! Cargo binaries will not work'))  # noqa: E501
					console.print(Warning(message=f'Run "export PATH=$PATH:{default_cargo_bin}" to add the binaries to your PATH'))
				bin_path = os.path.join(default_cargo_bin, binary_name)

		# Check for pip/pipx install
		elif 'pip install' in install_cmd or 'pipx install' in install_cmd:
			pipx_bin_dir = os.environ.get('PIPX_BIN_DIR')
			if pipx_bin_dir:
				if pipx_bin_dir not in path_entries:
					console.print(Warning(message=f'PIPX_BIN_DIR directory {pipx_bin_dir} not found in PATH ! Python binaries will not work'))  # noqa: E501
					console.print(Warning(message=f'Run "export PATH=$PATH:{pipx_bin_dir}" to add the binaries to your PATH'))
				bin_path = os.path.join(pipx_bin_dir, binary_name)
			else:
				default_local_bin = os.path.join(home, '.local', 'bin')
				if default_local_bin not in path_entries:
					console.print(Warning(message=f'Python bin directory {default_local_bin} not found in PATH ! Python binaries will not work'))  # noqa: E501
					console.print(Warning(message=f'Run "export PATH=$PATH:{default_local_bin}" to add the binaries to your PATH'))
				bin_path = os.path.join(default_local_bin, binary_name)

		# Check if binary exists
		if not os.path.exists(bin_path):
			which_cmd = f'which {binary_name}'
			which_ret = Command.execute(which_cmd, quiet=True, print_errors=False)
			if which_ret.return_code == 0:
				bin_path = which_ret.output.strip()
			else:
				console.print(Warning(message=f'Binary not found at {bin_path} or in PATH !'))
				return None

		# Symlink binary if needed
		console.print(Info(message=f'Binary found at {bin_path}'))
		if target_binary_name:
			target_bin_path = CONFIG.dirs.bin / target_binary_name
			cls._symlink_binary(bin_path, target_bin_path)
			return target_bin_path

		return bin_path

	@staticmethod
	def _musl_rustflags(current):
		"""Return RUSTFLAGS with static C runtime linking disabled, keeping any existing flags."""
		flag = '-Ctarget-feature=-crt-static'
		if flag in current.split():
			return current
		return f'{current} {flag}'.strip()

	@classmethod
	def _symlink_binary(cls, source_path, target_path):
		"""Symlink the binary to the given directory."""
		# The tool may already be installed at the target (e.g. CARGO_HOME/bin is the secator bin
		# dir). Replacing it would delete the binary and leave a symlink pointing to itself.
		if os.path.abspath(source_path) == os.path.abspath(target_path) or (
				os.path.exists(target_path) and os.path.samefile(source_path, target_path)):
			console.print(Info(message=f'Binary already at {target_path}, no symlink needed'))
			return
		console.print(Info(message=f'Symlinking binary {source_path} to {target_path}'))
		try:
			os.symlink(source_path, target_path)
		except OSError as e:
			if e.errno == errno.EEXIST:
				os.remove(target_path)
				os.symlink(source_path, target_path)
			else:
				raise e

	@classmethod
	def install(cls, config, version=None, install_prereqs=True, binary_name=None, target_binary_name=None):
		"""Install from source.

		Args:
			cls: ToolInstaller class.
			config (dict): A dict of distros as keys and a command as value.
			version (str, optional): Version to install.
			install_prereqs (bool, optional): Install pre-requisites.
			binary_name (str, optional): Custom binary name to use after installation.
			target_binary_name (str, optional): Custom binary name to use instead of repo name.

		Returns:
			Status: install status.
		"""
		install_cmd = None
		if isinstance(config, str):
			install_cmd = config
		else:
			distribution = get_distro_config()
			if not distribution.pm_installer:
				return InstallerStatus.UNKNOWN_DISTRIBUTION
			for distros, command in config.items():
				if distribution.name in distros.split("|") or distros == '*':
					install_cmd = command
					break
		if not install_cmd:
			return InstallerStatus.INSTALL_SKIPPED_OK

		# On musl (apk), cargo must not link the C runtime statically. Pass the flag through the
		# environment rather than rewriting the command string: install commands may mention
		# `cargo` outside an invocation (e.g. a `command -v cargo` guard).
		extra_env = {}

		# Install build dependencies if needed
		if install_prereqs:
			regex = re.compile(r'(cargo\s+|go\s+|gem\s+|git\s+)')
			matches = regex.findall(install_cmd)
			matches = list(set(matches))
			for match in matches:
				match = match.strip()
				if match == 'cargo':
					status = PackageInstaller.install({'*': ['curl']})
					if not status.is_ok():
						return status
					rust_install_cmd = 'curl https://sh.rustup.rs -sSf | sh -s -- -y'
					distribution = get_distro_config()
					if not distribution.pm_installer:
						return InstallerStatus.UNKNOWN_DISTRIBUTION
					if distribution.pm_name == 'apk':
						extra_env['RUSTFLAGS'] = cls._musl_rustflags(os.environ.get('RUSTFLAGS', ''))
					status = SourceInstaller.install(rust_install_cmd)
					if not status.is_ok():
						return status
				if match == 'go':
					status = PackageInstaller.install({'apt': ['golang-go'], '*': ['go']})
					if not status.is_ok():
						return status
				if match == 'gem':
					status = PackageInstaller.install({'apk': ['ruby', 'ruby-dev'], 'pacman': ['ruby', 'rubygems'], 'apt': ['ruby-full', 'rubygems']})  # noqa: E501
					if not status.is_ok():
						return status
				if match == 'git':
					status = PackageInstaller.install({'*': ['git']})
					if not status.is_ok():
						return status

		# Handle version
		if '[install_version]' in install_cmd:
			version = version or 'latest'
			install_cmd = install_cmd.replace('[install_version]', version)
		elif '[install_version_strip]' in install_cmd:
			version = version or 'latest'
			install_cmd = install_cmd.replace('[install_version_strip]', version.lstrip('v'))

		# Run command. Authenticate git clones from GitHub with the configured token (via git's env-based
		# config, so the token never shows up in the printed command): anonymous clones get rate-limited.
		# git only applies the rewrite to URLs starting with https://github.com/, so it's a no-op otherwise.
		cls_attributes = {'shell': True}
		if extra_env:
			cls_attributes['extra_env'] = extra_env
		if CONFIG.cli.github_token:
			cls_attributes.setdefault('extra_env', {}).update({
				'GIT_CONFIG_COUNT': '1',
				'GIT_CONFIG_KEY_0': f'url.https://x-access-token:{CONFIG.cli.github_token}@github.com/.insteadOf',
				'GIT_CONFIG_VALUE_0': 'https://github.com/',
			})
		# `go install` module fetches through proxy.golang.org intermittently fail with
		# HTTP/2 INTERNAL_ERROR in CI and abort the whole build. Fall back to a direct (VCS)
		# fetch on ANY proxy error (the `|` separator, vs `,` which only falls back on 404/410).
		# Leave GOSUMDB on: Go refuses to auto-download a newer toolchain with it disabled.
		# The checksum lookup on sum.golang.org has no such fallback, so retry the whole command
		# when Go reports a network error.
		is_go = 'go install' in install_cmd or 'go get' in install_cmd
		if is_go:
			cls_attributes.setdefault('extra_env', {}).update({
				'GOPROXY': 'https://proxy.golang.org|direct',
			})
		attempts = 3 if is_go else 1
		for attempt in range(1, attempts + 1):
			ret = Command.execute(install_cmd, cls_attributes=cls_attributes, quiet=False)
			if ret.return_code == 0 or attempt == attempts or not GO_NETWORK_ERROR.search(ret.output or ''):
				break
			console.print(Warning(message=f'Network error while fetching Go modules, retrying ({attempt}/{attempts - 1})...'))
			time.sleep(5 * attempt)
		if ret.return_code != 0:
			if "could not read Username for 'https://github.com'" in (ret.output or ''):
				console.print(Warning(message='GitHub refused the anonymous git clone (rate limit reached, or private / missing repository).'))  # noqa: E501
				if not CONFIG.cli.github_token:
					console.print(Warning(message='Consider setting env variable SECATOR_CLI_GITHUB_TOKEN or use secator config set cli.github_token $TOKEN.'))  # noqa: E501
			return InstallerStatus.INSTALL_FAILED

		# Get binary path
		if binary_name:
			binary_path = cls._get_bin_path(install_cmd, binary_name, target_binary_name)
			if not binary_path:
				return InstallerStatus.BINARY_NOT_FOUND

		return InstallerStatus.SUCCESS


class GithubInstaller:
	"""Install a tool from GitHub releases."""

	@classmethod
	def install(cls, github_handle, version='latest', version_prefix='', target_binary_name=None):
		"""Find and install a release from a GitHub handle {user}/{repo}.

		Args:
			github_handle (str): A GitHub handle {user}/{repo}
			version (str): Version to install (default: 'latest')
			version_prefix (str): Version prefix (default: '')
			target_binary_name (str, optional): Custom binary name to use instead of repo name

		Returns:
			InstallerStatus: status.
		"""
		_, repo = tuple(github_handle.split('/'))
		release = cls.get_release(github_handle, version=version, version_prefix=version_prefix)
		if not release:
			console.print(Warning(message=f'Could not find release {version} for {github_handle}.'))
			return InstallerStatus.GITHUB_RELEASE_NOT_FOUND

		# Find the right asset to download
		system, arch, os_identifiers, arch_identifiers = cls._get_platform_identifier()
		download_url = cls._find_matching_asset(release['assets'], os_identifiers, arch_identifiers)
		if not download_url:
			console.print(Warning(message=f'Could not find a GitHub release matching distribution (system: {system}, arch: {arch}).'))  # noqa: E501
			return InstallerStatus.GITHUB_RELEASE_UNMATCHED_DISTRIBUTION

		# Download and unpack asset
		console.print(Info(message=f'Found release URL: {download_url}'))
		# Use custom binary name if provided, otherwise use repo name
		final_binary_name = target_binary_name or repo
		return cls._download_and_unpack(download_url, CONFIG.dirs.bin, repo, final_binary_name)

	@classmethod
	def get_release(cls, github_handle, version='latest', version_prefix=''):
		"""Get release from GitHub.

		Args:
			github_handle (str): A GitHub handle {user}/{repo}.

		Returns:
			dict: Release JSON from GitHub releases.
		"""
		if not github_handle:
			return False
		owner, repo = tuple(github_handle.split('/'))
		if version == 'latest':
			url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
		else:
			url = f"https://api.github.com/repos/{owner}/{repo}/releases/tags/{version_prefix}{version}"
		headers = {}
		if CONFIG.cli.github_token:
			headers['Authorization'] = f'Bearer {CONFIG.cli.github_token}'
		try:
			debug(f'Fetching release {version} from {url}', sub='installer')
			response = requests.get(url, headers=headers, timeout=5)
			response.raise_for_status()
			latest_release = response.json()
			return latest_release
		except requests.RequestException as e:
			console.print(Warning(message=f'Failed to fetch latest release for {github_handle}: {str(e)}'))
			if isinstance(e, (requests.ConnectionError, requests.Timeout)):
				warn_github_unreachable()
			if 'rate limit exceeded' in str(e):
				console.print(Warning(message='Consider setting env variable SECATOR_CLI_GITHUB_TOKEN or use secator config set cli.github_token $TOKEN.'))  # noqa: E501
			return None

	@classmethod
	def get_latest_version(cls, github_handle, version_prefix=None):
		latest_release = cls.get_release(github_handle, version='latest', version_prefix=version_prefix)
		if not latest_release:
			return None
		return latest_release['tag_name'].lstrip('v')

	@classmethod
	def _get_platform_identifier(cls):
		"""Generate lists of possible identifiers for the current platform."""
		system = platform.system().lower()
		arch = platform.machine().lower()

		# Mapping common platform.system() values to those found in release names
		os_mapping = {
			'linux': ['linux'],
			'windows': ['windows', 'win'],
			'darwin': ['darwin', 'macos', 'osx', 'mac']
		}

		# Enhanced architecture mapping to avoid conflicts
		arch_mapping = {
			'x86_64': ['amd64', 'x86_64', '64bit', 'x64'],
			'amd64': ['amd64', 'x86_64', '64bit', 'x64'],
			'aarch64': ['arm64', 'aarch64'],
			'armv7l': ['armv7', 'arm'],
			'386': ['386', 'x86', 'i386', '32bit', 'x32'],
		}

		os_identifiers = os_mapping.get(system, [])
		arch_identifiers = arch_mapping.get(arch, [])
		return system, arch, os_identifiers, arch_identifiers

	@classmethod
	def _find_matching_asset(cls, assets, os_identifiers, arch_identifiers):
		"""Find a release asset matching the current platform more precisely."""
		potential_matches = []

		for asset in assets:
			asset_name = asset['name'].lower()
			if any(os_id in asset_name for os_id in os_identifiers) and \
			   any(arch_id in asset_name for arch_id in arch_identifiers):
				potential_matches.append(asset['browser_download_url'])

		# Preference ordering for file formats, if needed
		preferred_formats = ['.tar.gz', '.zip']

		for format in preferred_formats:
			for match in potential_matches:
				if match.endswith(format):
					return match

		if potential_matches:
			return potential_matches[0]

	@classmethod
	def _download_and_unpack(cls, url, destination, repo_name, binary_name):
		"""Download and unpack a release asset.

		Args:
			cls (Runner): Task class.
			url (str): GitHub release URL.
			destination (str): Local destination.
			repo_name (str): GitHub repository name (used to find binary in archive).
			binary_name (str): Final binary name to use (may differ from repo_name).

		Returns:
			InstallerStatus: install status.
		"""
		console.print(Info(message=f'Downloading and unpacking to {destination}...'))
		response = requests.get(url, timeout=5)
		if not response.status_code == 200:
			return InstallerStatus.GITHUB_RELEASE_FAILED_DOWNLOAD

		# Create a temporary directory to extract the archive
		date_str = datetime.now().strftime("%Y%m%d_%H%M%S")
		temp_dir = os.path.join("/tmp", f'{repo_name}_{date_str}')
		os.makedirs(temp_dir, exist_ok=True)

		console.print(Info(message=f'Extracting binary to {temp_dir}...'))
		if url.endswith('.zip'):
			with zipfile.ZipFile(io.BytesIO(response.content)) as zip_ref:
				zip_ref.extractall(temp_dir)
		elif url.endswith('.tar.gz'):
			with tarfile.open(fileobj=io.BytesIO(response.content), mode='r:gz') as tar:
				tar.extractall(path=temp_dir)
		else:
			with Path(f'{temp_dir}/{repo_name}').open('wb') as f:
				f.write(response.content)

		# For archives, find and move the binary that matches the repo name
		binary_path = cls._find_binary_in_directory(temp_dir, repo_name)
		if binary_path:
			os.chmod(binary_path, 0o755)  # Make it executable
			final_destination = os.path.join(destination, binary_name)
			console.print(Info(message=f'Moving binary to {final_destination}...'))
			shutil.move(binary_path, final_destination)  # Move the binary with custom name
			return InstallerStatus.SUCCESS
		else:
			console.print(Error(message='Binary matching the repository name was not found in the archive.'))
			return InstallerStatus.GITHUB_BINARY_NOT_FOUND_IN_ARCHIVE

	@classmethod
	def _find_binary_in_directory(cls, directory, binary_name):
		"""Search for the binary in the given directory that matches the repository name."""
		for root, _, files in os.walk(directory):
			for file in files:
				# Match the file name exactly with the repository name
				if file.startswith(binary_name):
					return os.path.join(root, file)
		return None


def which(command):
	"""Run which on a command.

	Args:
		command (str): Command to check.

	Returns:
		secator.Command: Command instance.
	"""
	return Command.execute(f'which {command}', quiet=True, print_errors=False)


# A Python tool that cannot even import (missing module, removed stdlib module on a newer
# interpreter, broken dependency pin) dies with an uncaught traceback on ANY invocation.
_CRASH_MARKER = 'Traceback (most recent call last):'


class VersionCommandCrashed(Exception):
	"""The tool's version command crashed instead of printing a version."""


def get_version(version_cmd):
	"""Run version command and match first version number found.

	Args:
		version_cmd (str): Command to get the version.

	Returns:
		str: Version string, or None when no version is found.

	Raises:
		VersionCommandCrashed: the command exited non-zero with an uncaught traceback. Its output must not
			be parsed for a version: interpreter paths in the traceback (e.g. ``python3.12``)
			would otherwise be reported as the tool's version.
	"""
	from secator.runners import Command
	ret = Command.execute(version_cmd, quiet=True, print_errors=False)
	output = ret.output or ''
	# Require a failing exit too: a tool may log a handled traceback and still print its version.
	if ret.return_code != 0 and _CRASH_MARKER in output:
		lines = [line.strip() for line in output.splitlines() if line.strip()]
		raise VersionCommandCrashed(lines[-1] if lines else 'uncaught traceback')
	versions = get_versions_from_string(output)
	if not versions:
		return None
	return versions[0]


def parse_version(ver):
	from packaging import version as _version
	try:
		return _version.parse(ver)
	except _version.InvalidVersion:
		version_regex = re.compile(r'(\d+\.\d+(?:\.\d+)?)')
		match = version_regex.search(ver)
		if match:
			return _version.parse(match.group(1))
		return None


def get_version_info(name, version_flag=None, github_handle=None, install_github_version_prefix=None, install_cmd=None, install_version=None, version=None, bleeding=False):  # noqa: E501
	"""Get version info for a command.

	Args:
		name (str): Command name.
		version_flag (str): Version flag.
		github_handle (str): Github handle.
		install_github_version_prefix (str): Github version prefix.
		install_cmd (str): Install command.
		install_version (str): Install version.
		version (str): Existing version.
		bleeding (bool): Bleeding edge.

	Return:
		dict: Version info.
	"""
	from secator.installer import GithubInstaller
	info = {
		'name': name,
		'installed': False,
		'version': version,
		'version_cmd': None,
		'latest_version': None,
		'install_version': None,
		'location': None,
		'status': '',
		'outdated': False,
		'bleeding': False,
		'source': None,
		'broken': False,
		'errors': [],
	}

	# Get binary path
	location = which(name).output
	if not location or not Path(location).exists():
		info['installed'] = False
		info['status'] = 'missing'
		return info
	info['location'] = location
	info['installed'] = True

	# Get latest / recommanded version
	latest_version = None
	if install_version and not bleeding:
		ver = parse_version(install_version)
		info['latest_version'] = str(ver)
		info['install_version'] = str(ver)
		info['source'] = 'supported'
		if ver:
			latest_version = str(ver)
	else:
		latest_version = None
		if not CONFIG.offline_mode:
			if github_handle:
				latest_version = GithubInstaller.get_latest_version(
					github_handle,
					version_prefix=install_github_version_prefix,
				)
				info['latest_version'] = latest_version
				info['source'] = 'github'
			elif isinstance(install_cmd, str) and install_cmd.startswith('pip'):
				try:
					req = requests.get(f'https://pypi.org/pypi/{name}/json', timeout=5)
				except requests.RequestException as e:  # proxy / TLS / DNS: degrade to "latest unknown"
					debug(f'Failed to fetch latest version for {name} from pypi: {e}', sub='installer')
					info['errors'].append(f'Cannot reach pypi to get latest version: {e}')
					req = None
				# NB: do NOT reuse `version` here — it holds the caller's current version.
				pypi_version = parse_version('0')
				if req is not None and req.status_code == requests.codes.ok:
					j = json.loads(req.text.encode(req.encoding))
					releases = j.get('releases', [])
					for release in releases:
						ver = parse_version(release)
						if ver and not ver.is_prerelease and not ver.is_postrelease and not ver.is_devrelease:
							pypi_version = max(pypi_version, ver)
							latest_version = str(pypi_version)
							info['source'] = 'pypi'
			else:
				info['errors'].append('Cannot get latest version for query method (github, pip) is available')
	info['latest_version'] = f'v{latest_version}' if install_version and install_version.startswith('v') else latest_version  # noqa: E501

	# Get current version
	version_flag = None if version_flag == OPT_NOT_SUPPORTED else version_flag
	if version_flag and not version:
		version_cmd = f'{name} {version_flag}'
		info['version_cmd'] = version_cmd
		try:
			version = get_version(version_cmd)
		except VersionCommandCrashed as e:
			info['errors'].append(f'Version command crashed: {e}. Version command: {version_cmd}')
			info['status'] = 'broken'
			info['broken'] = True
			return info
		info['version'] = version
		if not version:
			info['errors'].append(f'Error fetching version for command. Version command: {version_cmd}')
			info['status'] = 'version fetch error'
			return info

	# Check if up-to-date
	if version and latest_version:
		outdated = parse_version(version) < parse_version(latest_version)
		equal = parse_version(version) == parse_version(latest_version)
		if outdated:
			info['status'] = 'outdated'
			info['outdated'] = True
		elif equal:
			info['status'] = 'latest'
		else:
			info['status'] = 'bleeding'
			info['bleeding'] = True
			if install_version:
				info['errors'].append(f'Version {version} is greather than the recommended version {latest_version}')
			else:
				info['errors'].append(f'Version {version} is greather than the latest version {latest_version}')
	elif not version:
		info['status'] = 'current unknown'
	elif not latest_version:
		info['status'] = 'latest unknown'
		if CONFIG.offline_mode:
			info['status'] += r' [dim orange1]\[offline][/]'
		elif any('Cannot reach' in e for e in info['errors']):
			info['status'] += r' [dim orange1]\[unreachable][/]'

	return info


@cache
def warn_github_unreachable():
	"""Warn (once per process) that GitHub is unreachable and how to silence it."""
	console.print(Warning(message='GitHub is unreachable. If secator runs offline or behind a proxy, run [bold green4]secator config set offline_mode true[/] to suppress this warning.'))  # noqa: E501


def check_updates(timeout=(1, 1)):
	"""Check GitHub for a newer secator release or newer bundled data files, at most once a day.

	Prints a one-line hint when an update is available and a warning when GitHub is unreachable.
	Prints nothing when everything is up to date or the check fails for another reason.

	Args:
		timeout (tuple): (connect, read) timeout (s) of each of the two GitHub API requests: excluding DNS
			resolution, an unreachable GitHub fails in about 1s and a slow one takes at most 4s.
	"""
	stamp = CONFIG.dirs.data / '.update_check'
	if stamp.exists() and time.time() - stamp.stat().st_mtime < 86400:
		return
	try:
		stamp.touch()
	except OSError as e:
		debug(f'Skipping update check, cannot write {stamp}: {e}', sub='installer')
		return
	session = get_session(retries=0)
	headers = {'Authorization': f'Bearer {CONFIG.cli.github_token}'} if CONFIG.cli.github_token else {}
	api_url = 'https://api.github.com/repos/freelabz/secator'
	try:
		release = session.get(f'{api_url}/releases/latest', headers=headers, timeout=timeout)
		release.raise_for_status()
		latest_version = release.json()['tag_name'].lstrip('v')
		# Directory listing: gives the git blob sha and size of each data file without downloading it.
		data_files = session.get(f'{api_url}/contents/secator/data?ref=main', headers=headers, timeout=timeout)
		data_files.raise_for_status()
		remote_files = {f['name']: (f['sha'], f['size']) for f in data_files.json()}
		outdated = parse_version(VERSION) < parse_version(latest_version)
	except (requests.ConnectionError, requests.Timeout):
		warn_github_unreachable()
		return
	except (requests.RequestException, ValueError, KeyError, TypeError) as e:
		debug(f'Update check failed: {e}', sub='installer')
		return
	if outdated:
		console.print(Info(message=f'secator {latest_version} is available (current: {VERSION}). Run [bold green4]secator update[/] to update secator and its data files.'))  # noqa: E501
		return
	stale = []
	kev_sha = remote_files.get(KEV_FILENAME, (None, 0))[0]
	if kev_sha and kev_sha != get_kev_sha():
		stale.append('CISA KEV catalog')
	# CVE names are refreshed from the vulnamer release, which can be ahead of main, and are
	# append-only: the copy on main is newer only when it is larger.
	try:
		names_size = cve_names_path().stat().st_size
	except OSError:
		names_size = 0
	if remote_files.get(CVE_NAMES_FILENAME, (None, 0))[1] > names_size:
		stale.append('CVE names')
	if stale:
		console.print(Info(message=f'Newer data files are available ({", ".join(stale)}). Run [bold green4]secator update --data-only[/] to refresh them.'))  # noqa: E501


# Package manager name -> (install command, cleanup command).
PACKAGE_MANAGERS = {
	'apt': ('apt install -y --no-install-recommends', 'rm -rf /var/lib/apt/lists/*'),
	'pacman': ('pacman -S --noconfirm --needed', None),
	'apk': ('apk add --no-cache', None),
	'dnf': ('dnf install -y', 'dnf clean all'),
	'yum': ('yum -y', 'yum clean all'),
	'zypper': ('zypper -n', 'zypper clean --all'),
	'brew': ('brew install', None),
	'winget': ('winget install --disable-interactivity', None),
	'choco': ('choco install -y --no-progress', None),
	'scoop': ('scoop', None),
}

# Other commands of a known package manager, so that a full-command override (e.g. `apt-get install -y`)
# selects the dependencies declared for that package manager (e.g. under the `apt` key).
PACKAGE_MANAGER_ALIASES = {
	'apt-get': 'apt',
	'aptitude': 'apt',
	'microdnf': 'dnf',
}


def get_distro_config():
	"""Detects the system's package manager based on the OS distribution and return the default installation command.

	The ``SECATOR_PACKAGE_MANAGER`` environment variable forces the package manager. It takes either a known
	package manager name (e.g. ``apt``, ``apk``, ``dnf``), or a full install command (e.g. ``apt-get install -y``).

	Returns:
		Distribution: detected distribution and package manager.
	"""
	installer = None
	finalizer = None
	system = platform.system()
	distrib = system

	if system == "Linux":
		distrib = distro.like() or distro.id()
		distrib = distrib.split(' ')[0] if distrib else None

		if distrib in ["ubuntu", "debian", "linuxmint", "popos", "kali"]:
			installer, finalizer = PACKAGE_MANAGERS['apt']
		elif distrib in ["arch", "manjaro", "endeavouros", "cachyos"]:
			installer, finalizer = PACKAGE_MANAGERS['pacman']
		elif distrib in ["alpine"]:
			installer, finalizer = PACKAGE_MANAGERS['apk']
		elif distrib in ["fedora"]:
			installer, finalizer = PACKAGE_MANAGERS['dnf']
		elif distrib in ["centos", "rhel", "rocky", "alma"]:
			installer, finalizer = PACKAGE_MANAGERS['yum']
		elif distrib in ["opensuse", "sles"]:
			installer, finalizer = PACKAGE_MANAGERS['zypper']

	elif system == "Darwin":  # macOS
		installer, finalizer = PACKAGE_MANAGERS['brew']

	elif system == "Windows":
		if shutil.which("winget"):
			installer, finalizer = PACKAGE_MANAGERS['winget']
		elif shutil.which("choco"):
			installer, finalizer = PACKAGE_MANAGERS['choco']
		else:
			installer, finalizer = PACKAGE_MANAGERS['scoop']  # Alternative package manager for Windows

	# If explicitly set by the user, use that one
	forced = os.environ.get('SECATOR_PACKAGE_MANAGER', '').strip()
	if forced:
		if forced in PACKAGE_MANAGERS:
			installer, finalizer = PACKAGE_MANAGERS[forced]
		else:
			installer, finalizer = forced, None

	if not installer:
		console.print(Error(message=f'Could not find installer for your distribution (system: {system}, distrib: {distrib})'))  # noqa: E501

	manager = installer.split(' ')[0] if installer else ''
	manager = PACKAGE_MANAGER_ALIASES.get(manager, manager)
	config = Distribution(
		pm_installer=installer,
		pm_finalizer=finalizer,
		pm_name=manager,
		name=distrib,
		system=system
	)
	return config


def fmt_health_table_row(version_info, category=None):
	name = version_info['name']
	version = version_info['version']
	if version:
		version = version.lstrip('v')
	status = version_info['status']
	installed = version_info['installed']
	latest_version = version_info['latest_version']
	if latest_version:
		latest_version = latest_version.lstrip('v')
	source = version_info.get('source')
	name_str = f'[magenta]{name:<13}[/]'

	# Format version row
	_version = version or ''
	_version = f'[bold green]{_version:<10}[/]'
	if status == 'latest':
		_version += f' [bold green](latest {source})[/]'
	elif status == 'bleeding':
		msg = f'bleeding >{latest_version} {source}' if source else f'bleeding >{latest_version}'
		_version += f' [bold orange1]({msg})[/]'
	elif status == 'outdated':
		_version += ' [bold red](outdated)[/]'
		if latest_version:
			_version += f' [dim](<{latest_version} {source})[/]'
	elif status == 'missing':
		_version = '[bold red]missing[/]'
	elif status == 'missing_ok':
		_version = '[dim green]not installed        [/]'
	elif status == 'ok':
		_version = '[bold green]ok        [/]'
	elif status == 'broken':
		_version = '[bold red]broken[/]     [dim](crashes on start)[/]'
	elif status == 'version fetch error':
		_version = '[bold orange1]unknown[/]    [dim](current unknown)[/]'
	elif status:
		if not version and installed:
			_version = '[bold green]ok        [/]'
		_version += f' [dim]({status}[/])'

	row = (name_str, _version)
	return row


def get_health_table():
	table = Table(box=None, show_header=False)
	for col in ['name', 'version']:
		table.add_column(col)
	return table
