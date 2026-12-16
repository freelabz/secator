# Secator Configuration Reference

> **Quick links:** [File Location](#configuration-file-location) · [CLI Commands](#configuration-management) · [Environment Variables](#environment-variable-overrides) · [Full Example](#complete-configuration-example)

Secator's configuration lives in `~/.secator/config.yml`. Every option can also be overridden with a `SECATOR_*` environment variable (see [Environment Variable Overrides](#environment-variable-overrides)).

---

## Table of Contents

| Section | Description |
|---------|-------------|
| [debug](#debug) | Debug output filtering |
| [dirs](#dirs) | Data directory paths |
| [celery](#celery) | Distributed task queue |
| [cli](#cli) | CLI behavior |
| [runners](#runners) | Task runner settings |
| [http](#http) | HTTP / proxy settings |
| [tasks](#tasks) | Task-level settings |
| [workflows](#workflows) | Workflow-level settings |
| [scans](#scans) | Scan-level settings |
| [payloads](#payloads) | Payload templates |
| [wordlists](#wordlists) | Wordlist templates |
| [profiles](#profiles) | Execution profiles |
| [drivers](#drivers) | Execution drivers |
| [workspace](#workspace) | Workspace settings |
| [addons](#addons) | Optional integrations |
| [providers](#providers) | Data providers |
| [kev](#kev) | CISA KEV catalog source |
| [cve_names](#cve_names) | Readable CVE names dataset |
| [security](#security) | Security controls |
| [offline_mode](#offline_mode) | Offline operation |

---

## Configuration File Location

| | |
|-|--|
| **Default path** | `~/.secator/config.yml` |
| **Override via** | `SECATOR_DIRS_DATA` environment variable |

The configuration file is created automatically on first run. You can edit it directly or use the `secator config` commands.

---

## debug

**Type:** `string` · **Default:** `''`

Controls which debug components produce output. Accepts a comma-separated list of component names or patterns.

| Value | Effect |
|-------|--------|
| `''` (empty) | No debug output (default) |
| `all` or `1` | All debug output |
| `celery,hooks` | Only Celery and hook output |
| `cve.*` | All CVE components (regex) |

### Matching Behavior

- **Simple names** (no wildcard) → `sub.startswith(pattern)` — prefix matching
- **Patterns with `*`** → `re.match(pattern + '$', sub)` — regex matching with automatic end-anchor

### Available Components

| Component | Description |
|-----------|-------------|
| `celery` | Celery task execution |
| `celery.app` | Celery application init |
| `celery.data` | Celery data operations |
| `celery.poll` | Celery polling |
| `celery.state` | Celery state management |
| `cli` | CLI operations |
| `config` | Configuration loading |
| `cve` | CVE operations |
| `cve.circl` | CIRCL CVE provider |
| `cve.match` | CVE matching |
| `cve.nmap` | Nmap CVE detection |
| `cve.provider` | CVE provider operations |
| `cve.vulners` | Vulners CVE provider |
| `duplicates` | Duplicate detection |
| `end` | Task completion |
| `error` | Error handling |
| `extractor` | Output extraction |
| `extractors` | Output extractors |
| `hooks` | Hook execution |
| `hooks.gcs` | Google Cloud Storage hooks |
| `hooks.mongodb` | MongoDB hooks |
| `init` | Initialization |
| `init.options` | Option initialization |
| `installer` | Tool installation |
| `item` | Item processing |
| `item.convert` | Item conversion |
| `item.duplicate` | Duplicate detection per item |
| `line.print` | Line printing |
| `line.process` | Line processing |
| `monitor` | Monitoring |
| `run` | Task execution |
| `start` | Task start |
| `stats` | Statistics |
| `template` | Template operations |
| `unittest` | Unit testing |
| `unittest.dict` | Dict unit tests |
| `unittest.item` | Item unit tests |
| `validators` | Validation |

```yaml
# Examples
debug: all                   # everything
debug: celery,hooks          # two components (prefix match)
debug: cve.*                 # regex — cve.match, cve.circl, …
debug: ''                    # disabled (default)
```

---

## dirs

**Type:** `object`

Directory paths used by Secator. All paths support `~` expansion.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `dirs.bin` | `Path` | `~/.local/bin` | Binary executables |
| `dirs.share` | `Path` | `~/.local/share` | Shared data files |
| `dirs.data` | `Path` | `~/.secator` | Root data directory |
| `dirs.templates` | `Path` | `{data}/templates` | Workflow/scan templates |
| `dirs.reports` | `Path` | `{data}/reports` | Generated reports |
| `dirs.wordlists` | `Path` | `{data}/wordlists` | Wordlists |
| `dirs.cves` | `Path` | `{data}/cves` | CVE data |
| `dirs.payloads` | `Path` | `{data}/payloads` | Exploit payloads |
| `dirs.revshells` | `Path` | `{data}/revshells` | Reverse shell payloads |
| `dirs.celery_data` | `Path` | `{data}/celery/data` | Celery data files |
| `dirs.celery_results` | `Path` | `{data}/celery/results` | Celery result files |

```yaml
dirs:
  data: ~/.secator
  bin: ~/.local/bin
  wordlists: /custom/wordlists
```

---

## celery

**Type:** `object`

Celery distributed task queue settings.

### Broker

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `celery.broker_url` | `string` | `filesystem://` | Broker URL |
| `celery.broker_pool_limit` | `int` | `10` | Max broker connections |
| `celery.broker_connection_timeout` | `float` | `4.0` | Connection timeout (s) |
| `celery.broker_visibility_timeout` | `int` | `3600` | Visibility timeout (s) |
| `celery.broker_transport_options` | `string` | `''` | JSON broker transport options |

**Broker URL examples:**
- `filesystem://` — file system (default)
- `redis://localhost:6379/0` — Redis
- `amqp://guest:guest@localhost:5672//` — RabbitMQ

### Result Backend

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `celery.result_backend` | `string` | `file://{dirs.celery_results}` | Result backend URL |
| `celery.result_backend_transport_options` | `string` | `''` | JSON backend transport options |
| `celery.result_expires` | `int` | `86400` | Result TTL in seconds (1 day) |
| `celery.result_extended` | `bool` | `false` | Also store each task's name, args, kwargs, worker, retries and queue in the result backend |
| `celery.override_default_logging` | `bool` | `true` | Override Celery logging |

### Task Behavior

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `celery.task_acks_late` | `bool` | `false` | Acknowledge after execution |
| `celery.task_send_sent_event` | `bool` | `false` | Emit task-sent events |
| `celery.task_reject_on_worker_lost` | `bool` | `false` | Reject on worker loss |
| `celery.task_max_timeout` | `int` | `-1` | Max task duration (s); `-1` = unlimited |
| `celery.task_memory_limit_mb` | `int` | `-1` | Max task memory (MB); `-1` = unlimited |

### Worker

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `celery.worker_max_tasks_per_child` | `int` | `20` | Tasks before worker recycle |
| `celery.worker_prefetch_multiplier` | `int` | `1` | Tasks to prefetch per worker |
| `celery.worker_send_task_events` | `bool` | `false` | Workers emit task events |
| `celery.worker_kill_after_task` | `bool` | `false` | Kill worker after each task |
| `celery.worker_kill_after_idle_seconds` | `int` | `-1` | Kill worker after idle (s); `-1` = disabled |
| `celery.worker_command_verbose` | `bool` | `false` | Verbose worker command output |

```yaml
celery:
  broker_url: redis://localhost:6379/0
  result_backend: redis://localhost:6379/1
  worker_max_tasks_per_child: 50
  result_expires: 172800  # 2 days
```

Celery's own `CELERY_BROKER_URL`, `CELERY_BROKER_READ_URL`, `CELERY_BROKER_WRITE_URL` and
`CELERY_RESULT_BACKEND` variables take precedence over `celery.broker_url` / `celery.result_backend`
inside the Celery app; secator prints a warning when one of them is set to a different value.

---

## cli

**Type:** `object`

CLI behavior settings.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `cli.github_token` | `string` | `$GITHUB_TOKEN` or `''` | GitHub API token |
| `cli.stdin_timeout` | `int` | `1000` | Stdin timeout (ms) |
| `cli.show_http_response_headers` | `bool` | `false` | Show HTTP response headers |
| `cli.show_command_output` | `bool` | `false` | Show raw command output |
| `cli.exclude_http_response_headers` | `list[str]` | `[connection, content_type, content_length, date, server]` | Headers to hide |
| `cli.date_format` | `string` | `%m/%d/%Y` | Date display format (use `%d/%m/%Y` for European) |
| `cli.check_updates` | `bool` | `true` | Check GitHub once a day at startup for a new secator version or newer data files |

```yaml
cli:
  github_token: ghp_xxxxxxxxxxxxxxxxxxxx
  date_format: "%d/%m/%Y"   # European format
  show_http_response_headers: true
  exclude_http_response_headers: [date, server]
```

---

## runners

**Type:** `object`

Settings that control how tasks, workflows, and scans execute.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `runners.input_chunk_size` | `int` | `100` | Inputs per chunk |
| `runners.progress_update_frequency` | `int` | `20` | Progress update interval (items) |
| `runners.stat_update_frequency` | `int` | `20` | Stats update interval (items) |
| `runners.backend_update_frequency` | `int` | `5` | Backend push interval (s) |
| `runners.poll_frequency` | `int` | `5` | Distributed status poll interval (s) |
| `runners.threads` | `int` | `50` | Default thread count |
| `runners.prompt_timeout` | `int` | `20` | Interactive prompt timeout (s) |
| `runners.chunk_rate_limit` | `bool` | `true` | Rate-limit chunk processing |
| `runners.show_subtasks` | `bool` | `false` | Show non-chunk subtasks in the CLI progress panel of Celery runs |
| `runners.skip_cve_search` | `bool` | `false` | Skip CVE enrichment |
| `runners.skip_cve_low_confidence` | `bool` | `false` | Skip low-confidence CVEs |
| `runners.remove_duplicates` | `bool` | `false` | Deduplicate results |

```yaml
runners:
  input_chunk_size: 50
  threads: 100
  remove_duplicates: true
  skip_cve_search: false
```

---

## http

**Type:** `object`

HTTP request and proxy settings. See [Routing scans through a proxy / Tor](#routing-scans-through-a-proxy--tor) for how these are used.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `http.socks5_proxy` | `string` | `` (empty) | SOCKS5 proxy URL used by `--proxy auto`/`socks5` when set (e.g. `socks5://127.0.0.1:9050`). Empty by default — no proxy unless you configure one. |
| `http.http_proxy` | `string` | `` (empty) | HTTP/HTTPS proxy URL used by `--proxy auto`/`http` when set (e.g. `http://proxy.example.com:8080`). Empty by default. |
| `http.store_responses` | `bool` | `true` | Store HTTP responses to disk |
| `http.response_max_size_bytes` | `int` | `100000` | Max stored response size (~97 KB) |
| `http.proxychains_command` | `string` | `proxychains` | Proxychains binary used by `--proxy proxychains` |
| `http.freeproxy_timeout` | `int` | `1` | Free proxy test timeout (s) used by `--proxy random` |
| `http.default_header` | `string` | `User-Agent: Mozilla/5.0 (Windows NT 10.0…) Chrome/134` | Default HTTP header |

```yaml
http:
  socks5_proxy: socks5://127.0.0.1:9050   # e.g. point at a local Tor SOCKS5 endpoint
  http_proxy: http://proxy.example.com:8080
  store_responses: true
  response_max_size_bytes: 500000
  default_header: "User-Agent: MyCustomAgent/1.0"
```

> **Note:** `http.socks5_proxy` and `http.http_proxy` are **empty by default** —
> secator ships with no built-in proxy. `--proxy auto` only does something once
> you set one of them (otherwise the proxy is ignored and a warning is printed).

### Routing scans through a proxy / Tor

Many tasks accept a `--proxy` option. The value selects how the command is
proxied:

| `--proxy` value | Effect |
|-----------------|--------|
| `auto` | Use `http.socks5_proxy` if the tool supports SOCKS5 and it is set, otherwise `http.http_proxy` if supported and set. If neither is set, the proxy is ignored (a warning is printed). If the task is marked as a proxychains task, `auto` wraps it with proxychains. |
| `proxychains` | On tasks marked as proxychains tasks (e.g. `nmap`), wrap the command with the `http.proxychains_command` binary (default `proxychains`). On other tasks the proxy is ignored and a warning is printed. |
| `random` | Pick a random free public proxy (HTTP only) via FreeProxy, using `http.freeproxy_timeout`. |
| `socks5://host:port` | Use this explicit SOCKS5 proxy. |
| `http://host:port` | Use this explicit HTTP proxy. |

Examples:

```bash
# Use the configured socks5_proxy / http_proxy (whichever the tool supports)
secator x httpx example.com --proxy auto

# Explicit SOCKS5 proxy (e.g. a local Tor endpoint)
secator x httpx example.com --proxy socks5://127.0.0.1:9050

# Explicit HTTP proxy
secator x httpx example.com --proxy http://proxy.example.com:8080

# A random free public proxy (HTTP only)
secator x httpx example.com --proxy random

# Route through proxychains
secator x nmap example.com --proxy proxychains
```

**Setting the default proxy.** Point `--proxy auto` at a fixed proxy either in
the config file or via `SECATOR_HTTP_*` environment variables:

```bash
# config file (~/.secator/config.yml)
secator config set http.socks5_proxy socks5://127.0.0.1:9050
secator config set http.http_proxy   http://proxy.example.com:8080

# or environment variables
export SECATOR_HTTP_SOCKS5_PROXY=socks5://127.0.0.1:9050
export SECATOR_HTTP_HTTP_PROXY=http://proxy.example.com:8080
```

**Tor recipe.** Run a local Tor daemon that exposes a SOCKS5 endpoint (by
default `127.0.0.1:9050`), point `http.socks5_proxy` at it, then scan with
`--proxy auto`:

```bash
# 1. Start a local Tor service (installs the SOCKS5 listener on 127.0.0.1:9050)
#    e.g. on Debian/Ubuntu: sudo apt install tor && sudo service tor start
#    or run the tor binary directly: tor

# 2. Point secator's SOCKS5 proxy at the Tor endpoint
export SECATOR_HTTP_SOCKS5_PROXY=socks5://127.0.0.1:9050

# 3. Run through Tor
secator x httpx example.com --proxy auto
# (equivalently: --proxy socks5://127.0.0.1:9050)
```

> **Caveats:**
> - Tor must be running and listening on the SOCKS5 port you configured.
> - Traffic over Tor is noticeably **slower** than a direct connection.
> - **Not all tools honour a proxy.** A task that does not support the proxy
>   option prints a warning and runs unproxied — never assume every task in a
>   workflow/scan is routed through Tor. Verify per tool.

---

## tasks

**Type:** `object`

Task-level output settings.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `tasks.exporters` | `list[str]` | `[json, csv, txt, markdown]` | Available export formats |
| `tasks.overrides` | `dict` | `{}` | Per-task option overrides |

`tasks.overrides` lets you set default options for specific tasks:

```yaml
tasks:
  exporters: [json, csv]
  overrides:
    nmap:
      rate: 1000
    httpx:
      timeout: 30
```

---

## workflows

**Type:** `object`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `workflows.exporters` | `list[str]` | `[json, csv, txt, markdown]` | Available export formats |

```yaml
workflows:
  exporters: [json, csv]
```

---

## scans

**Type:** `object`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `scans.exporters` | `list[str]` | `[json, csv, txt, markdown]` | Available export formats |

```yaml
scans:
  exporters: [json]
```

---

## payloads

**Type:** `object`

Payload management.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `payloads.templates` | `dict[str, str]` | See below | Name → URL/path mapping |

**Default templates:**

| Name | Source |
|------|--------|
| `lse` | `https://github.com/diego-treitos/linux-smart-enumeration/…/lse.sh` |
| `linpeas` | `https://github.com/carlospolop/PEASS-ng/…/linpeas.sh` |
| `sudo_killer` | `https://github.com/TH3xACE/SUDO_KILLER/…/V3.zip` |

URLs support:
- `https://` — downloaded automatically
- `git+https://` — cloned as a Git repository
- `/absolute/path` or `~/relative` — local file

```yaml
payloads:
  templates:
    custom_payload: https://example.com/payload.sh
    custom_repo: git+https://github.com/user/repo.git
    local_script: /path/to/local/script.sh
```

---

## wordlists

**Type:** `object`

Wordlist management.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `wordlists.defaults` | `dict[str, str]` | `{http: bo0m_fuzz, dns: combined_subdomains, http_params: burp-parameter-names}` | Type → wordlist name |
| `wordlists.templates` | `dict[str, str]` | See below | Name → URL/path |

**Default templates:**

| Name | Source |
|------|--------|
| `bo0m_fuzz` | SecLists fuzz.txt |
| `combined_subdomains` | SecLists combined_subdomains.txt |
| `directory_list_small` | directory-list-2.3-small.txt |
| `burp-parameter-names` | SecLists burp-parameter-names.txt |

```yaml
wordlists:
  defaults:
    http: my_custom_wordlist
  templates:
    my_custom_wordlist: https://example.com/wordlist.txt
```

---

## profiles

**Type:** `object`

Execution profiles that preset task options.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `profiles.defaults` | `list[str]` | `[]` | Profiles applied automatically |

**Built-in profiles** (in `secator/configs/profiles/`):

| Profile | Effect |
|---------|--------|
| `aggressive` | Fast, noisy scans |
| `sneaky` | Slow, stealthy scans |
| `passive` | Passive recon only |
| `insane` | Maximum intensity |
| `paranoid` | Maximum stealth |
| `polite` | Rate-limited, respectful |
| `http_headless` | Headless browser HTTP scanning |
| `http_record` | HTTP scanning with recording |

```yaml
profiles:
  defaults: [polite]
```

---

## drivers

**Type:** `object`

Execution driver settings.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `drivers.defaults` | `list[str]` | `[]` | Default execution drivers |

```yaml
drivers:
  defaults: [docker]
```

---

## workspace

**Type:** `object`

Workspace settings.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `workspaces.current` | `string` | `''` | Current workspace name |

```yaml
workspaces:
  current: my-project
```

---

## addons

**Type:** `object`

Optional integrations and addon configurations.

### addons.gdrive — Google Drive

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `addons.gdrive.drive_parent_folder_id` | `string` | `''` | Target Drive folder ID |
| `addons.gdrive.credentials_path` | `string` | `''` | Path to credentials JSON |

### addons.gcs — Google Cloud Storage

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `addons.gcs.bucket_name` | `string` | `''` | GCS bucket name |
| `addons.gcs.credentials_path` | `string` | `''` | Path to a service account key JSON (default: application default credentials) |

### addons.mongodb — MongoDB

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `addons.mongodb.url` | `string` | `mongodb://localhost` | Connection URL |
| `addons.mongodb.max_pool_size` | `int` | `10` | Max connection pool size |
| `addons.mongodb.server_selection_timeout_ms` | `int` | `5000` | Server selection timeout (ms) |
| `addons.mongodb.max_items` | `int` | `-1` | Max items stored; `-1` = unlimited |
| `addons.mongodb.duplicate_main_copy_fields` | `list[str]` | `[screenshot_path, stored_response_path, is_false_positive, is_acknowledged, verified, tags]` | Fields copied from duplicate items |

### addons.vulners — Vulners CVE Provider

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `addons.vulners.enabled` | `bool` | `false` | Enable Vulners integration |
| `addons.vulners.api_key` | `string` | `''` | Vulners API key |

### addons.discord — Discord Notifications

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `addons.discord.webhook_url` | `string` | `''` | Webhook URL |
| `addons.discord.bot_token` | `string` | `''` | Bot token (alternative to webhook) |
| `addons.discord.send_runner_updates` | `bool` | `true` | Send runner lifecycle events |
| `addons.discord.send_findings` | `bool` | `true` | Send finding notifications |
| `addons.discord.finding_types` | `list[str]` | `[vulnerability]` | Finding types to notify |
| `addons.discord.min_severity` | `string` | `high` | Minimum severity for notifications |

### addons.celery_events — Run-end events

Used by the `celery_events` driver (`--driver celery_events`): when a top-level run ends
(`on_run_end` hook), it publishes a Celery task so a deployment can start post-run
processing without polling. The task gets keyword arguments only: `runner_type`,
`runner_id`, `name`, `status`, `workspace_id`, `end_time`. Best effort: a broker error
is logged at debug level (`SECATOR_DEBUG=hooks.celery_events`) and never fails the run.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `addons.celery_events.run_end_task` | `string` | `''` | Name of the Celery task to publish. Empty = the driver does nothing |
| `addons.celery_events.queue` | `string` | `''` | Queue to publish to. Empty = Celery's default routing |

### addons.api — Secator Cloud API

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `addons.api.url` | `string` | `https://app.secator.cloud/api` | API base URL |
| `addons.api.key` | `string` | `''` | API key |
| `addons.api.header_name` | `string` | `Bearer` | Auth header scheme |
| `addons.api.force_ssl` | `bool` | `true` | Require TLS |
| `addons.api.timeout` | `int` | `60` | Request timeout (s) |
| `addons.api.retries` | `int` | `3` | Retries of api driver and api query backend requests on gateway errors (HTTP 502/503/504) and on connections that could not be established (refused, connect timeout, DNS). Idempotent methods are also retried on read errors (read timeout, dropped connection). A POST (create) is retried on HTTP 503 and on connection errors only. `0` disables retries |
| `addons.api.retry_backoff` | `float` | `1.0` | Backoff factor (s): the first retry is immediate, retry N waits `retry_backoff * 2^(N-1)` (2s, 4s with the default) |
| `addons.api.runner_create_endpoint` | `string` | `runners` | Runner creation endpoint |
| `addons.api.runner_update_endpoint` | `string` | `runner/{runner_id}` | Runner update endpoint |
| `addons.api.runner_delete_endpoint` | `string` | `{runner_type}/{runner_id}` | Runner delete endpoint |
| `addons.api.finding_create_endpoint` | `string` | `findings` | Finding creation endpoint |
| `addons.api.finding_update_endpoint` | `string` | `finding/{finding_id}` | Finding update endpoint |
| `addons.api.finding_search_endpoint` | `string` | `findings/_search` | Finding search endpoint |
| `addons.api.workspace_get_endpoint` | `string` | `workspace/{workspace_id}` | Workspace fetch endpoint |
| `addons.api.workspace_delete_endpoint` | `string` | `workspace/{workspace_id}` | Workspace delete endpoint |

### addons.ai — AI Assistant

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `addons.ai.providers` | `dict` | `{}` | Named model providers, `{id: provider}` (see **Model providers** below) |
| `addons.ai.default_provider` | `string` | `''` | Provider id serving a model named without one |
| `addons.ai.api_key` | `string` | `''` | AI provider API key (deprecated: `providers.<id>.api_key`) |
| `addons.ai.api_base` | `string` | `''` | Custom API base URL (deprecated: `providers.<id>.api_base`) |
| `addons.ai.oauth2_endpoint` | `string` | `''` | OAuth2 token URL (https). When set (and `api_key` is empty), a `client_credentials` token is fetched and sent as the API key to `api_base` only (https `api_base` required); refreshed before expiry and once on a 401. Must be set explicitly: when empty, OAuth2 is not used (the `ai` task warns if a client id/secret is set). The usual value is the origin of `api_base` + `/oauth2/token` (`https://company.com/v1` → `https://company.com/oauth2/token`) |
| `addons.ai.oauth2_client_id` | `string` | `''` | OAuth2 client id (sent with HTTP Basic auth, form-encoded per RFC 6749) |
| `addons.ai.oauth2_client_secret` | `string` | `''` | OAuth2 client secret |
| `addons.ai.oauth2_scope` | `string` | `''` | Optional OAuth2 scope (the four `oauth2_*` keys are deprecated: `providers.<id>.oauth2_*`) |
| `addons.ai.default_model` | `string` | `''` | Default AI model (a model reference, see below). Empty until set: `secator ai --setup` picks it (an interactive `secator ai` run starts the setup when it is empty) |
| `addons.ai.intent_model` | `string` | `''` | Lightweight intent-detection model (a model reference; empty: the default model) |
| `addons.ai.temperature` | `float` | `0.7` | Sampling temperature |
| `addons.ai.max_tokens_total` | `int` | `100000` | Max tokens per session |
| `addons.ai.user_response_timeout` | `int` | `600` | User interaction timeout (s) |
| `addons.ai.background_max_jobs` | `int` | `3` | Background jobs (background tool calls and subagents) running at once |
| `addons.ai.encrypt_pii` | `bool` | `true` | Encrypt PII before sending |
| `addons.ai.exec_wrappers` | `list[str]` | `[]` | Extra exec wrappers whose wrapped command the AI shell guardrails re-check |
| `addons.ai.permissions` | `dict` | See below | AI permission policy |
| `addons.ai.fetch_url_ssrf_protection` | `bool` | `false` | Strict SSRF mode for the AI `fetch_url` tool: resolve the host locally and require public IPs, plus a connected-peer check (DNS rebinding). Off = no address filtering (http/https only). Enable on shared or server-side deployments. |
| `addons.ai.web_proxy_url` | `string` | `''` | Proxy for the AI's own web calls only (`fetch_url`, `web_search`): `http://`, `https://` or `socks5h://` (socks needs `pip install 'requests[socks]'`). `HTTP(S)_PROXY` env vars are ignored by `fetch_url`. In strict mode the target host must still resolve locally. |

**Custom provider / OpenAI-compatible gateway.** Any OpenAI-compatible endpoint (a
gateway/router, a self-hosted server, etc.) works by setting `addons.ai.api_base` +
`addons.ai.api_key` and using an `openai/<model-id>` model name — LiteLLM then routes
the OpenAI wire format to your base. `secator ai --setup` automates this: first **pick a
provider** — any LiteLLM provider (on its default base), a **named gateway** from the
registry, or a **custom base** (enter a URL). A known provider lists just its models; a
gateway/custom base lists the endpoint's live models from `GET <api_base>/models` (falling
back to `GET <api_base>/v1/models` when the base has no `/v1` suffix) and saves your choice
as `openai/<id>`.

For a gateway with a self-signed / non-public TLS cert, set `SSL_VERIFY=False` (the same
env knob litellm uses for inference) so the model-listing call skips cert verification too.

Named providers come from a small JSON registry — a bundled `secator/ai/providers.json`
plus an optional user file at `<SECATOR_DIRS_DATA>/ai_providers.json` (which overrides
bundled entries by `name`). Add a gateway with a data-only entry — no code:

```json
{
  "providers": [
    { "name": "myrouter", "label": "My Router", "api_base": "https://api.myrouter.ai/v1", "docs": "https://docs.myrouter.ai", "key_hint": "sk-mr-" }
  ]
}
```

**Model providers.** Several providers can be configured at once, each with its own endpoint
and auth, and a model of any of them can be used anywhere a model is chosen: `--model`,
`default_model`, `intent_model`, `fallback_model`, a subagent's model, and `/model` in a chat
(the next model call goes to the new model with its provider's credentials; the conversation
is kept). A provider entry:

| Field | Description |
|-------|-------------|
| `type` | A LiteLLM provider (`anthropic`, `openai`, `ollama`, `gemini`, `mistral`, …: the route the model is sent with), or a gateway of the registry below (e.g. `openrouter`, which also gives the API base). Empty: the model id is sent as written (it carries its own route). |
| `api_base` | https URL (http only for a bare localhost host); empty = the type's own |
| `auth` | `token` (default), `oauth2` or `none` (no key is sent, not even one of the environment) |
| `api_key` / `api_key_env` | `token`: the key, or the name of the env var holding it. Neither: the type's usual env var (`ANTHROPIC_API_KEY`, …) |
| `oauth2_endpoint`, `oauth2_client_id`, `oauth2_client_secret`, `oauth2_scope` | `oauth2`: the client-credentials grant described above, per provider. The token is kept in memory per client, refreshed before it expires and once on a 401 |
| `default_model` | The model picked when only the provider is named |
| `models` | Models offered when the provider cannot list its own (`/model` lists them live first) |

```yaml
addons:
  ai:
    default_provider: anthropic
    default_model: claude-sonnet-4-6          # -> anthropic/claude-sonnet-4-6
    fallback_model: work/openai/gpt-x         # a model of the `work` provider
    providers:
      anthropic:
        type: anthropic
        api_key_env: ANTHROPIC_API_KEY        # token auth, key read from the environment
      work:
        type: ''                              # models carry their own route (openai/...)
        api_base: https://llm.example.com/v1
        auth: oauth2
        oauth2_endpoint: https://llm.example.com/oauth2/token
        oauth2_client_id: secator
        oauth2_client_secret: <secret>
        models: [openai/gpt-x, openai/gpt-x-mini]
```

**Environment variables only.** For a config set only through environment variables (containers,
CI), each provider field has its own variable, `SECATOR_ADDONS_AI_PROVIDERS_<ID>_<FIELD>`:

```bash
SECATOR_ADDONS_AI_DEFAULT_PROVIDER=work
SECATOR_ADDONS_AI_DEFAULT_MODEL=work/openai/gpt-x
SECATOR_ADDONS_AI_PROVIDERS_WORK_API_BASE=https://llm.example.com/v1
SECATOR_ADDONS_AI_PROVIDERS_WORK_AUTH=oauth2
SECATOR_ADDONS_AI_PROVIDERS_WORK_OAUTH2_ENDPOINT=https://llm.example.com/oauth2/token
SECATOR_ADDONS_AI_PROVIDERS_WORK_OAUTH2_CLIENT_ID=secator
SECATOR_ADDONS_AI_PROVIDERS_WORK_OAUTH2_CLIENT_SECRET=<secret>
SECATOR_ADDONS_AI_PROVIDERS_ANTHROPIC_TYPE=anthropic
SECATOR_ADDONS_AI_PROVIDERS_ANTHROPIC_API_KEY_ENV=ANTHROPIC_API_KEY
```

`<FIELD>` is the longest field name the variable ends with (`..._API_KEY_ENV` sets `api_key_env`,
not `api_key`); the rest is the id, lowercased, underscores included (`..._MY_WORK_TYPE` sets
provider `my_work`). Ids set this way are lowercase, and cannot hold a hyphen (it is not allowed in
an environment variable name). A provider that is not in the config file is created with the
default fields. `models` takes a comma-separated list or a JSON array. An unknown field, or an
invalid value (e.g. `AUTH=basic`), is ignored with a message and the provider is left as it was.

The whole dict can also be set as JSON:

```bash
SECATOR_ADDONS_AI_PROVIDERS='{"work": {"api_base": "https://llm.example.com/v1", "auth": "oauth2", "oauth2_endpoint": "https://llm.example.com/oauth2/token", "oauth2_client_id": "secator", "oauth2_client_secret": "<secret>"}, "anthropic": {"type": "anthropic", "api_key_env": "ANTHROPIC_API_KEY"}}'
```

The JSON variable replaces the file's providers; the per-field variables then apply on top of it
(file < `SECATOR_ADDONS_AI_PROVIDERS` < `SECATOR_ADDONS_AI_PROVIDERS_<ID>_<FIELD>`).

**Model references** are resolved by one rule, for every call:

1. `<provider>/<model>` where `<provider>` is a configured provider id: that provider, the rest
   is the model, slashes included (`work/openai/gpt-x` → provider `work`, model `openai/gpt-x`).
   A configured id wins over a LiteLLM route of the same name: with a provider named `openai`,
   `openai/gpt-x` is that provider's.
2. `default/<model>` when no provider is named `default`: the single-provider keys
   (`addons.ai.api_key`, `api_base`, `oauth2_*`).
3. Anything else (a bare model, or a first segment that is no provider id): `default_provider`,
   with the **whole** reference as the model; with no `default_provider`, the single-provider
   keys, exactly as before.

Each call gets the credentials of the provider that serves it; a key is only sent to the
endpoint it was configured for. Usage records carry `provider` and `provider_model` when a
named provider served the call. Manage providers from the **Providers** entry of the
`secator ai --setup` menu (add, edit, sign in or out, remove, set the default), list them with
`secator ai --providers` and their models with `secator ai --models <provider>`, and check a model
with `secator ai --test --model <provider>/<model>`.

**Migration from the single-provider keys.** The `api_key`, `api_base` and `oauth2_*` keys keep
working, read as the implicit provider `default`. The first `secator ai` (or `secator x ai`) run, listing or setup on a config
file that still has them moves them, as they are, to `providers.default` and sets
`default_provider: default`, after a backup (`config.yml.bak-<timestamp>`); it says what moved.
Model ids stay as they were (the migrated provider has an empty `type`). Nothing is written in a
worker, to a file that cannot be written, for configs set only through environment variables,
when providers are already set, or when one of the old keys is also set through the environment:
those keep working as read. The OAuth2 token cache is keyed by the client settings, which do
not change, so a fetched token stays in use. Set next to `providers`, the old keys are ignored
for models a provider serves, with a warning once per process.

Before:

```yaml
addons:
  ai:
    api_base: https://llm.example.com/v1
    oauth2_endpoint: https://llm.example.com/oauth2/token
    oauth2_client_id: secator
    oauth2_client_secret: <secret>
    default_model: openai/qwen
```

After:

```yaml
addons:
  ai:
    default_model: openai/qwen        # unchanged: served by the default provider
    default_provider: default
    providers:
      default:
        type: ''
        auth: oauth2
        api_base: https://llm.example.com/v1
        oauth2_endpoint: https://llm.example.com/oauth2/token
        oauth2_client_id: secator
        oauth2_client_secret: <secret>
```

**AI permission policy** (`addons.ai.permissions`) has three keys — `allow`, `deny`, and `ask` — each a list of permission rules:

```yaml
addons:
  ai:
    permissions:
      allow:
        - "target({targets})"
        - "read({workspace}/*,/tmp/*)"
        - "write({workspace}/.outputs/*,/tmp/*)"
        - "shell(curl,wget,dig,nmap,…)"
        - "task(*)"
        - "workflow(*)"
      deny:
        - "target(169.254.169.254)"
        - "target(127.0.0.1)"
        - "read(/etc/shadow)"
        - "read(~/.ssh/*)"
        - "shell(rm -rf /*,dd,mkfs)"
      ask:
        - "target(*)"
        - "shell(python,bash,sh,exec,…)"
        - "read(*)"
        - "write(*)"
```

**Full addon example:**
```yaml
addons:
  mongodb:
    url: mongodb://localhost:27017/secator
    max_items: 10000
  discord:
    webhook_url: https://discord.com/api/webhooks/…
    min_severity: medium
  gdrive:
    drive_parent_folder_id: 1a2b3c4d5e6f
    credentials_path: ~/.config/gdrive/credentials.json
  vulners:
    enabled: true
    api_key: VULNERS_API_KEY
  ai:
    api_key: sk-ant-…
    default_model: claude-sonnet-4-6
```

---

## providers

**Type:** `object`

Data provider defaults.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `providers.defaults` | `dict[str, str]` | `{cve: circl, exploit: exploitdb}` | Default provider per data type |

**Supported providers by type:**

| Type | Options |
|------|---------|
| `cve` | `circl`, `vulners` |
| `exploit` | `exploitdb` |

```yaml
providers:
  defaults:
    cve: vulners
    exploit: exploitdb
```

---

## kev

**Type:** `object`

Source of the CISA Known Exploited Vulnerabilities catalog used to tag vulnerabilities `kev`. The
catalog ships with secator (`secator/data/known_exploited_vulnerabilities.json`, refreshed nightly on
the main branch from the cisa.gov feed). `secator update` (or `secator update --data-only`) downloads
it from `kev.url` and writes the bytes unchanged, so the startup update check can compare the local
file with the mirror on main.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `kev.url` | `str` | mirror on the secator main branch (`raw.githubusercontent.com`) | Catalog to download |

---

## cve_names

**Type:** `object`

Readable names for vulnerabilities that a tool reports with a bare CVE id as name, from the
[vulnamer](https://github.com/freelabz/vulnamer) dataset. The dataset ships with secator as a sorted
TSV (`secator/data/cve_names.tsv`, refreshed nightly on the main branch like the CISA KEV mirror), so
an install without internet access names CVEs with the data of its release. `secator update` (or
`secator update --data-only`) downloads the latest dataset and rewrites the bundled file, or writes
`<dirs.cves>/cve_names.tsv` when the package dir is read-only; lookups use the larger of the two files
(names are append-only, so the larger file is the newer one). It is never downloaded automatically at
run time. The file is memory-mapped on use. The community name (e.g. `SIGRed`) prefixes the
"Product - Flaw" name when there is one. Names never change once published.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `cve_names.url` | `str` | vulnamer `dataset` release (`vuln_names.min.jsonl.gz`) | Dataset to download |
| `cve_names.path` | `str` | `''` (bundled file, or the cache file if larger) | Use only this TSV file (read and refresh) |

In offline mode, `secator update --data-only` prints a warning and keeps the bundled files.

A process that started without a usable file checks for it again every 5 minutes.

---

## security

**Type:** `object`

Security and installation controls.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `security.allow_local_file_access` | `bool` | `true` | Allow files outside the data directory |
| `security.auto_install_commands` | `bool` | `true` | Auto-install missing tools |
| `security.force_source_install` | `bool` | `false` | Build from source instead of binaries |
| `security.prompt_sudo_password` | `bool` | `true` | Prompt for sudo password when needed |

```yaml
security:
  allow_local_file_access: false
  auto_install_commands: true
  force_source_install: false
  prompt_sudo_password: false
```

`SECATOR_PACKAGE_MANAGER` (environment only) forces the system package manager used to install tool
dependencies. It takes a known package manager name (`apt`, `pacman`, `apk`, `dnf`, `yum`, `zypper`,
`brew`, `winget`, `choco`, `scoop`) or a full install command (e.g. `apt-get install -y`).

---

## offline_mode

**Type:** `bool` · **Default:** `false`

When `true`, disables all network activity:
- No wordlist/payload/tool downloads
- No CVE lookups
- No external API calls

```yaml
offline_mode: true
```

---

## Environment Variable Overrides

Every config key can be overridden with an environment variable:

```
SECATOR_<SECTION>_<KEY>=value
```

Dots in the config path become underscores; everything is uppercased.

```bash
# debug
export SECATOR_DEBUG=all

# dirs
export SECATOR_DIRS_DATA=/custom/path
export SECATOR_DIRS_WORDLISTS=/custom/wordlists

# celery
export SECATOR_CELERY_BROKER_URL=redis://localhost:6379/0
export SECATOR_CELERY_WORKER_MAX_TASKS_PER_CHILD=100

# cli
export SECATOR_CLI_GITHUB_TOKEN=ghp_xxxxxxxxxxxx
export SECATOR_CLI_DATE_FORMAT="%d/%m/%Y"

# runners
export SECATOR_RUNNERS_THREADS=200
export SECATOR_RUNNERS_REMOVE_DUPLICATES=true

# security
export SECATOR_SECURITY_AUTO_INSTALL_COMMANDS=false

# offline mode
export SECATOR_OFFLINE_MODE=true
```

Environment variables take precedence over the config file.

Values are validated against the config schema: boolean keys accept `true`/`false`, `1`/`0`, `yes`/`no`,
`on`/`off` (case-insensitive), and an invalid value (e.g. a non-integer for an integer key, or a value that
is not a JSON object for a dict key) is ignored with an `(override failed, ignored)` message.

---

## Configuration Management

```bash
# View current (non-default) config
secator config get

# View a single key
secator config get dirs.data

# Set a value
secator config set debug all
secator config set celery.worker_max_tasks_per_child 50
secator config set cli.date_format "%d/%m/%Y"

# Reset a value to its default
secator config unset debug

# View full config including defaults
secator config get --full
```

---

## Complete Configuration Example

```yaml
debug: celery,hooks

dirs:
  data: ~/.secator
  wordlists: /custom/wordlists

celery:
  broker_url: redis://localhost:6379/0
  result_backend: redis://localhost:6379/1
  worker_max_tasks_per_child: 50

cli:
  github_token: ghp_xxxxxxxxxxxxxxxxxxxx
  date_format: "%d/%m/%Y"

runners:
  input_chunk_size: 100
  threads: 100
  remove_duplicates: true

http:
  store_responses: true
  response_max_size_bytes: 500000

tasks:
  exporters: [json, csv]
  overrides:
    nmap:
      rate: 1000

workspace:
  default: my-project

providers:
  defaults:
    cve: vulners

addons:
  mongodb:
    url: mongodb://localhost:27017/secator
    max_items: 10000
  discord:
    webhook_url: https://discord.com/api/webhooks/…
    min_severity: medium
  vulners:
    enabled: true
    api_key: VULNERS_API_KEY

security:
  allow_local_file_access: true
  auto_install_commands: true
  prompt_sudo_password: false

offline_mode: false
```

---

## Deprecated keys

These keys had no effect and were removed. A config file or `SECATOR_*` variable that still sets one keeps
loading: the key is ignored with a one-time notice, and `secator config` drops it from the file on the next save.

`dirs.celery`, `dirs.performance`, `dirs.queries`, `cli.record`, `runners.skip_exploit_search`,
`wordlists.lists`, `addons.gdrive.enabled`, `addons.gcs.enabled`, `addons.worker` (the whole section),
`addons.mongodb.update_frequency` (use `runners.backend_update_frequency`), `addons.sqlite.enabled`,
`addons.ai.enabled`, `addons.ai.max_tokens`, `addons.ai.max_results`, `addons.discord.enabled`,
`addons.api.enabled`, `addons.mongodb.enabled` (use `celery.result_extended` to store extended task results).
Drivers and exporters are selected with `--driver` / `-o` or `drivers.defaults`.

`addons.mongodb.enabled` used to turn Celery's extended results **off** when set (they were on by default).
Extended results are now off by default: set `celery.result_extended: true` to keep the old default behaviour.
A config that had `addons.mongodb.enabled: true` needs no change.
