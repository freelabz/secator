# Changelog

## [0.67.0](https://github.com/freelabz/secator/compare/v0.66.0...v0.67.0) (2026-12-26)


### Features

* **ai:** redesign the AI session resume picker ([#1960](https://github.com/freelabz/secator/issues/1960)) ([80e4c1c](https://github.com/freelabz/secator/commit/80e4c1c38812dccd6152524b007c09cec75710a5))
* **ai:** unified agent and TUI work: subagent messaging, resume and wake, slash commands, TUI polish, guardrail and model-call fixes ([#1956](https://github.com/freelabz/secator/issues/1956)) ([c89e67b](https://github.com/freelabz/secator/commit/c89e67bdbaccaaf87398943662d85f0a8b4f8cce))
* **cli:** secator ai command with setup, test and resume ([#1935](https://github.com/freelabz/secator/issues/1935)) ([2f38e35](https://github.com/freelabz/secator/commit/2f38e35adecb67a59447b238f66ed22129a9b4ab))
* **data:** add .NET Framework to the technology catalog ([#1937](https://github.com/freelabz/secator/issues/1937)) ([d84374e](https://github.com/freelabz/secator/commit/d84374e68e13b7d33fff1c01b39f3c792b796193))
* **scans:** add an AI agents scan ([#1931](https://github.com/freelabz/secator/issues/1931)) ([92e8ffe](https://github.com/freelabz/secator/commit/92e8ffee0b0c19198363fa08d059192a8c7b2f0d))


### Bug Fixes

* **ai:** resolve directory changes conservatively in the shell permission check and escape background job text ([#1963](https://github.com/freelabz/secator/issues/1963)) ([99fe0bb](https://github.com/freelabz/secator/commit/99fe0bb7fc7386337eba357324d162c1b14bf8db))
* **droopescan:** install on pipx 1.22 (cement override, osx interpreter) ([#1959](https://github.com/freelabz/secator/issues/1959)) ([4980d27](https://github.com/freelabz/secator/commit/4980d2754bd1e1fed5c5ad426f4ce3c5580b3a58))
* **loader:** reject an external task that reuses a built-in task name ([#1961](https://github.com/freelabz/secator/issues/1961)) ([7e02f5a](https://github.com/freelabz/secator/commit/7e02f5afafd87c8562e5672055aa2e66c04e6cb3))
* **thread:** treat a missing target as a no-op instead of an error ([#1958](https://github.com/freelabz/secator/issues/1958)) ([a2808c1](https://github.com/freelabz/secator/commit/a2808c19dd1d26eeea1ab8bcadfc26765e232413))


### Reverts

* feat(cli): secator ai command with setup, test and resume ([#1941](https://github.com/freelabz/secator/issues/1941)) ([f59de90](https://github.com/freelabz/secator/commit/f59de902a1c019462d4a88653b80672a550d9889))


### Documentation

* **ai:** external tools are offered only through extra_tools ([#1940](https://github.com/freelabz/secator/issues/1940)) ([fee25f7](https://github.com/freelabz/secator/commit/fee25f7b953b5610c48c59470116eab367f49adf))

## [0.66.0](https://github.com/freelabz/secator/compare/v0.65.0...v0.66.0) (2026-12-14)


### Features

* **ai:** point the model to nerva to name a service on a non-HTTP port ([#1916](https://github.com/freelabz/secator/issues/1916)) ([93e66f8](https://github.com/freelabz/secator/commit/93e66f831d14145044ff8af21458f803edaca439))
* **ai:** record a finding's previous status on status changes ([#1922](https://github.com/freelabz/secator/issues/1922)) ([1339637](https://github.com/freelabz/secator/commit/1339637e481200df446632a8b69b48db3e931d2d))
* **ai:** steer run_shell toward few, quiet, capped commands ([#1889](https://github.com/freelabz/secator/issues/1889)) ([1b5e46b](https://github.com/freelabz/secator/commit/1b5e46baa9bacb1b56a5f769279ca135cab37291))
* **ai:** tell the model when a resumed conversation last ran on another machine ([#1904](https://github.com/freelabz/secator/issues/1904)) ([11d0781](https://github.com/freelabz/secator/commit/11d0781d3f30b3d861a8a035c09aea586b746d14))
* **tasks:** add nerva and deprecate fingerprintx ([#1909](https://github.com/freelabz/secator/issues/1909)) ([fda5eea](https://github.com/freelabz/secator/commit/fda5eead43531ce94b5171f4b7d6b5649d6479ba))
* **tui:** calmer status line, background jobs panel and context usage view ([#1924](https://github.com/freelabz/secator/issues/1924)) ([3eba3af](https://github.com/freelabz/secator/commit/3eba3afbae5008870eefd403acf8df28bcff4fc2))


### Bug Fixes

* **ai:** drop the redundant "Using model" line at the start of a run ([#1923](https://github.com/freelabz/secator/issues/1923)) ([ed88343](https://github.com/freelabz/secator/commit/ed88343353e546d47bfd3cb6a7099c621683924d))
* **ai:** keep subagents for big work ([#1928](https://github.com/freelabz/secator/issues/1928)) ([0322191](https://github.com/freelabz/secator/commit/0322191ace719d1c65b97b6cc69790c2058e9efc))
* **ai:** permission prompts and denials show the action they are about ([#1903](https://github.com/freelabz/secator/issues/1903)) ([e21beec](https://github.com/freelabz/secator/commit/e21beec099df04742d61793ef77f72887b443bea))
* **ai:** render every ai tool item in the console and the TUI ([#1905](https://github.com/freelabz/secator/issues/1905)) ([b1617bf](https://github.com/freelabz/secator/commit/b1617bfb2dc9ab4d50b9f90c24541aae0bd9a494))
* **ai:** report a shell command that failed before it started ([#1898](https://github.com/freelabz/secator/issues/1898)) ([82a952a](https://github.com/freelabz/secator/commit/82a952a4c9c668a5b80cc9fc558b461d9004af0c))
* **ai:** resume shows the last reply and the run's warnings and errors ([#1921](https://github.com/freelabz/secator/issues/1921)) ([0614336](https://github.com/freelabz/secator/commit/06143365ed68af1a9836757604c3ce29880b59c2))
* **ai:** run secator tasks with run_task, not run_shell ([#1927](https://github.com/freelabz/secator/issues/1927)) ([fe14235](https://github.com/freelabz/secator/commit/fe142356713fa350ed7054b9c5bd50f3af311694))
* **ai:** show each finding type's required fields up front ([#1925](https://github.com/freelabz/secator/issues/1925)) ([ffcf4d6](https://github.com/freelabz/secator/commit/ffcf4d67bce943698d32f95d883d80ca6c75a349))
* **ai:** subagents and heavy runs always run in the background; only shell picks ([#1899](https://github.com/freelabz/secator/issues/1899)) ([2f04780](https://github.com/freelabz/secator/commit/2f047808848fdaa55ba3c64091c90b7fcb3c7d45))
* **ai:** subagents of an auto run stay auto ([#1929](https://github.com/freelabz/secator/issues/1929)) ([c12c107](https://github.com/freelabz/secator/commit/c12c10751e814bd85e4de385fc4cee1b67ef5e12))
* **search_vulns:** only record vulnerabilities for targets tied to an asset ([#1913](https://github.com/freelabz/secator/issues/1913)) ([3332d9c](https://github.com/freelabz/secator/commit/3332d9ce2f5a92b5e3c9fa79afc2830965718eef))
* **tasks:** command task takes the shell line as --command, inputs stay targets ([#1901](https://github.com/freelabz/secator/issues/1901)) ([a9ca60e](https://github.com/freelabz/secator/commit/a9ca60ec5f0cb551ffeb818f593e4cd69dbe5ea5))
* **tui:** don't crash on a click that reaches an answered choice prompt ([#1911](https://github.com/freelabz/secator/issues/1911)) ([bf448d9](https://github.com/freelabz/secator/commit/bf448d9afad0cce6575727c9112139e568e17d4f))
* **tui:** render user messages and subagent prompts as Markdown ([#1919](https://github.com/freelabz/secator/issues/1919)) ([b3ca22e](https://github.com/freelabz/secator/commit/b3ca22ed56a2313d98fb724631aa0c13faf3a2cc))
* **tui:** show query results when a query_workspace call is opened ([#1920](https://github.com/freelabz/secator/issues/1920)) ([2c34600](https://github.com/freelabz/secator/commit/2c3460036bdf1a716d04df7473535c39af90e08c))
* **tui:** show the prompt a subagent was given ([#1910](https://github.com/freelabz/secator/issues/1910)) ([cdd87f0](https://github.com/freelabz/secator/commit/cdd87f0662ccfb812cc1b23e339e83c89e1e5355))
* **tui:** tell runner history runs apart; keep note bodies as plain text ([#1915](https://github.com/freelabz/secator/issues/1915)) ([d72f631](https://github.com/freelabz/secator/commit/d72f6314c6a91d0497944e91b0b1191bcb97e940))


### Reverts

* **ai:** drop the resume note keyed on the machine hostname ([#1908](https://github.com/freelabz/secator/issues/1908)) ([3b1b9ee](https://github.com/freelabz/secator/commit/3b1b9ee671d109bc0aaaa32b8e47ec633beb76fc))

## [0.65.0](https://github.com/freelabz/secator/compare/v0.64.0...v0.65.0) (2026-12-08)


### Features

* **ai:** stamp when a vulnerability is verified or fixed ([#1893](https://github.com/freelabz/secator/issues/1893)) ([c201216](https://github.com/freelabz/secator/commit/c201216c7f66000e3c6369eec3f700fc3106449e))
* **ai:** use findings attached to the user message ([#1897](https://github.com/freelabz/secator/issues/1897)) ([36691c9](https://github.com/freelabz/secator/commit/36691c923795cdf9d5dfd03fb0f8d4856bdc2f5b))


### Bug Fixes

* **ai:** exploit mode starts from the facts it is given and handles several vulnerabilities ([#1895](https://github.com/freelabz/secator/issues/1895)) ([a373edb](https://github.com/freelabz/secator/commit/a373edbe4b37ae17a4f508dc79824772ebe40f74))
* **ai:** hide duplicate findings from query_workspace by default ([#1891](https://github.com/freelabz/secator/issues/1891)) ([dccb2a9](https://github.com/freelabz/secator/commit/dccb2a9032e4d0cc97778004d998832a006b56a6))

## [0.64.0](https://github.com/freelabz/secator/compare/v0.63.0...v0.64.0) (2026-12-07)


### Features

* add fingerprintx service fingerprinting task ([#1879](https://github.com/freelabz/secator/issues/1879)) ([c707dbf](https://github.com/freelabz/secator/commit/c707dbfd8af73f59ab6a0e7d07e4e83b033a5fb6))
* **ai:** sticky fallback model with auto-failover on refusal, block and unavailable ([#1875](https://github.com/freelabz/secator/issues/1875)) ([95b2ce6](https://github.com/freelabz/secator/commit/95b2ce632b1484705e660d1e3372fb423901f6b8))
* let config disable a task ([#1886](https://github.com/freelabz/secator/issues/1886)) ([30c6351](https://github.com/freelabz/secator/commit/30c6351afd9b6d7b54b2d05aa8efb6b7cc19b6c4))
* make the wpscan step of the wordpress workflow optional ([#1888](https://github.com/freelabz/secator/issues/1888)) ([5b6d7af](https://github.com/freelabz/secator/commit/5b6d7afc0385f200049bd16385a8c9c5c067c592))


### Bug Fixes

* **ai:** only load context files that declare a frontmatter type ([#1884](https://github.com/freelabz/secator/issues/1884)) ([6379fde](https://github.com/freelabz/secator/commit/6379fdea679684176f75bfd7be13f74a9629bfef))
* **celery:** demote task-chunking progress logs from info to debug ([#1880](https://github.com/freelabz/secator/issues/1880)) ([9175dce](https://github.com/freelabz/secator/commit/9175dceb54d0b8199347e2d294990d9c491a8418))
* **installer:** retry go install on transient network errors ([#1887](https://github.com/freelabz/secator/issues/1887)) ([eee2616](https://github.com/freelabz/secator/commit/eee26166f398fe2f0204dd971c145eafe1c53dfc))
* **output:** don't print the redundant raw_product on Technology items ([#1877](https://github.com/freelabz/secator/issues/1877)) ([dccc10f](https://github.com/freelabz/secator/commit/dccc10fcc8e29cf3b79fdbac7ebc33147920993e))
* **search_vulns:** resolve uncatalogued versions via created product IDs ([#1881](https://github.com/freelabz/secator/issues/1881)) ([fc1d2f7](https://github.com/freelabz/secator/commit/fc1d2f7d97b4115a68cf2fed584a2e2cfaf94b73))

## [0.63.0](https://github.com/freelabz/secator/compare/v0.62.0...v0.63.0) (2026-12-07)


### Features

* **ai:** guide shell commands through the configured web proxy ([#1864](https://github.com/freelabz/secator/issues/1864)) ([ce2f8e5](https://github.com/freelabz/secator/commit/ce2f8e5912afe296149b7aefdefd8ea7f0b7eb54))
* **tui:** pin a running tasks and subagents strip to the ai chat ([#1868](https://github.com/freelabz/secator/issues/1868)) ([55d2fc8](https://github.com/freelabz/secator/commit/55d2fc8272a6c68f77b5c865e2ba62c1763974c4))


### Bug Fixes

* **tui:** grey info lines and yellow warnings ([#1867](https://github.com/freelabz/secator/issues/1867)) ([6495397](https://github.com/freelabz/secator/commit/6495397fe001061ccc816d45094fc4c49095c637))

## [0.62.0](https://github.com/freelabz/secator/compare/v0.61.0...v0.62.0) (2026-12-04)


### Features

* **ai:** /retry-fallback to retry the last turn on the fallback model ([#1859](https://github.com/freelabz/secator/issues/1859)) ([0d8a3fc](https://github.com/freelabz/secator/commit/0d8a3fc93b47419ca6b9ed72783778ffde4f9bee))


### Bug Fixes

* **ai:** ask the stop tool for two or more choices, never a one-item menu ([#1858](https://github.com/freelabz/secator/issues/1858)) ([d2d154e](https://github.com/freelabz/secator/commit/d2d154e2c9ed5551d5d2aa4427c5b00075910efb))
* **ai:** robust TUI refresh, visible retries and reliable resume ([#1863](https://github.com/freelabz/secator/issues/1863)) ([518f89b](https://github.com/freelabz/secator/commit/518f89b24c8abab9a5a7814c8149b9bcfd8556f7))

## [0.61.0](https://github.com/freelabz/secator/compare/v0.60.0...v0.61.0) (2026-12-04)


### Features

* **ai:** record each LLM call's cache usage and provider-reported cost ([#1841](https://github.com/freelabz/secator/issues/1841)) ([12ced50](https://github.com/freelabz/secator/commit/12ced50a3e70c62159c0d6a51710bfc0d814bbb1))
* **ai:** run heavy child runners as background jobs by default ([#1856](https://github.com/freelabz/secator/issues/1856)) ([8a739f8](https://github.com/freelabz/secator/commit/8a739f8410ff00fc191195c3c4f5a17a4356051a))
* **ai:** track in-progress exploit attempts ([#1849](https://github.com/freelabz/secator/issues/1849)) ([1c6be9f](https://github.com/freelabz/secator/commit/1c6be9f45cd7d7666efa3a72ba27fc5d835df4ed))
* **tui:** compact input box and bottom bar in the AI chat ([#1857](https://github.com/freelabz/secator/issues/1857)) ([ca653cf](https://github.com/freelabz/secator/commit/ca653cf89a1867853ef8cd9d00cd6789afdee788))


### Bug Fixes

* **ai:** page through the full model list in ai setup ([#1854](https://github.com/freelabz/secator/issues/1854)) ([8d39dfa](https://github.com/freelabz/secator/commit/8d39dfa876722344c84169fff9a0cf4fff9d9602))
* **cli:** keep installed addons' dependencies on secator update ([#1852](https://github.com/freelabz/secator/issues/1852)) ([7297239](https://github.com/freelabz/secator/commit/729723939799b33ced0c0527caa6400572169ac5))
* **katana:** only pass -no-sandbox with headless mode ([#1855](https://github.com/freelabz/secator/issues/1855)) ([e2a0b2f](https://github.com/freelabz/secator/commit/e2a0b2fa42807c25ee974e6caaa63d3c36607c04))
* **nmap:** keep a vulners CVE that no provider knows ([#1834](https://github.com/freelabz/secator/issues/1834)) ([a7b53b5](https://github.com/freelabz/secator/commit/a7b53b5d78c7843bb0e5596b4285c8ba934579ef))
* **output_types:** add extra_data to Certificate ([#1835](https://github.com/freelabz/secator/issues/1835)) ([4fe957c](https://github.com/freelabz/secator/commit/4fe957cc5e61e05ee588b8c6a6cd3da40f00aca6))
* **profiles:** give the stealth profile a real description ([#1837](https://github.com/freelabz/secator/issues/1837)) ([e79e918](https://github.com/freelabz/secator/commit/e79e918679b243558cac5b349dd5f69990677234))

## [0.60.0](https://github.com/freelabz/secator/compare/v0.59.0...v0.60.0) (2026-12-02)


### Features

* **ai:** background jobs on the rewritten agent loop ([b74c33f](https://github.com/freelabz/secator/commit/b74c33f46716fb5e5d9d49659ea45d8cf3c884bc))
* **tui:** show the workspace in the AI bottom bar ([#1846](https://github.com/freelabz/secator/issues/1846)) ([926db00](https://github.com/freelabz/secator/commit/926db00c6538c0f9f746bc2c869c7ea50168cd96))


### Bug Fixes

* **ai:** child runners never prompt on the terminal under the full-screen display ([#1839](https://github.com/freelabz/secator/issues/1839)) ([aa0df7a](https://github.com/freelabz/secator/commit/aa0df7aa074793c5b8f2cc948095f8986ab5c8b0))
* **ai:** compact on context overflow and back off on rate limits ([#1843](https://github.com/freelabz/secator/issues/1843)) ([e5acaca](https://github.com/freelabz/secator/commit/e5acacab38b67f9403b71826a03a7f6b8f49c369))
* **ai:** hand back a summary however a subagent ends ([#1813](https://github.com/freelabz/secator/issues/1813)) ([bea67d6](https://github.com/freelabz/secator/commit/bea67d617f487ebe0a1ad373edb0e61c8249d3b8))
* **ai:** keep tool output from closing the untrusted-data wrapper ([#1847](https://github.com/freelabz/secator/issues/1847)) ([051e1c8](https://github.com/freelabz/secator/commit/051e1c8d18127cf29e46455b5e60257079b44cf6))
* **ai:** short values and words of prose after a secret key are not masked ([#1844](https://github.com/freelabz/secator/issues/1844)) ([f7237c7](https://github.com/freelabz/secator/commit/f7237c7586ef943c59b2ae09e77d320fd27d410e))
* **celery:** make the secator app current in every thread ([#1850](https://github.com/freelabz/secator/issues/1850)) ([2175676](https://github.com/freelabz/secator/commit/2175676f14ddc1bf24beae4ec1d02f76c182ae17))

## [0.59.0](https://github.com/freelabz/secator/compare/v0.58.1...v0.59.0) (2026-11-30)


### Features

* **ai:** show the current model in the TUI status bar ([#1818](https://github.com/freelabz/secator/issues/1818)) ([b58dfbe](https://github.com/freelabz/secator/commit/b58dfbefc1167713452b4a48ad80e8375fd0d6f7))
* **ai:** subagent permissions under guardrails (live inheritance, spawn approval, fail fast) ([#1816](https://github.com/freelabz/secator/issues/1816)) ([2b13fba](https://github.com/freelabz/secator/commit/2b13fba7fc850b0010fe4445e7bd1d65a68efcf8))
* **query:** search terms in the query language (field:value, free text, -exclude) ([#1791](https://github.com/freelabz/secator/issues/1791)) ([622f403](https://github.com/freelabz/secator/commit/622f403a0d614695ae736bd827f344f1f13ba68a))
* secator workspace migrate between drivers ([#1770](https://github.com/freelabz/secator/issues/1770)) ([073e7c4](https://github.com/freelabz/secator/commit/073e7c48f06ced74f7ac97f1b3019f0c264052da))
* **tui:** clearer info, warning and error items with a collapsible traceback ([#1824](https://github.com/freelabz/secator/issues/1824)) ([0403d39](https://github.com/freelabz/secator/commit/0403d391ac12ddc6f0b5366b68851bb8bbed778e))


### Bug Fixes

* **ai:** always send max_tokens and retry with a trimmed history on context overflow ([#1812](https://github.com/freelabz/secator/issues/1812)) ([9190bea](https://github.com/freelabz/secator/commit/9190beac841338479456f29bbefe0d314b550eec))
* **ai:** connect fetch_url to the address it checked ([#1795](https://github.com/freelabz/secator/issues/1795)) ([b0f19a4](https://github.com/freelabz/secator/commit/b0f19a46001a21994884a69a942330c4168f39df))
* **ai:** flag shell-expanded and integer-IPv4 hosts in network commands ([#1808](https://github.com/freelabz/secator/issues/1808)) ([b3862ef](https://github.com/freelabz/secator/commit/b3862ef47f8f705fc476182b14e174ca459e5b8f))
* **ai:** honour SSL_VERIFY in fetch_url and web search; don't crash on TLS errors ([#1826](https://github.com/freelabz/secator/issues/1826)) ([189515f](https://github.com/freelabz/secator/commit/189515f579276c544d0b2bf96c269009572ebd71))
* **ai:** keep child runs' output locations at their defaults ([#1806](https://github.com/freelabz/secator/issues/1806)) ([fff9fbc](https://github.com/freelabz/secator/commit/fff9fbcbfe899451bdfcff6ca09b4fe7857404ec))
* **ai:** keep the parent's scope and environment on child runs ([#1821](https://github.com/freelabz/secator/issues/1821)) ([05d8daa](https://github.com/freelabz/secator/commit/05d8daaf3aed17bcc5e4c475ac61dd5c50b518be))
* **ai:** keep the subagent card out of its own parent link ([#1802](https://github.com/freelabz/secator/issues/1802)) ([4ec11f1](https://github.com/freelabz/secator/commit/4ec11f15f98fca405b2a176cf5982c1f53c22f17))
* **ai:** keep tool calls from every reply choice; replay text and tool calls apart ([#1825](https://github.com/freelabz/secator/issues/1825)) ([1f85841](https://github.com/freelabz/secator/commit/1f85841128c78fe548a1a283b90e14338ac5914a))
* **ai:** key tasks the ai task spawns on task_id in every store ([#1790](https://github.com/freelabz/secator/issues/1790)) ([664c6d9](https://github.com/freelabz/secator/commit/664c6d94a67a3bde5a032dd9f2982a610cc83060))
* **ai:** let a subagent resolve its parent's placeholders ([#1815](https://github.com/freelabz/secator/issues/1815)) ([2fed52f](https://github.com/freelabz/secator/commit/2fed52fe7d82f968c1dd3f79b2ecaef3280c408d))
* **ai:** let the model test a local lab on the machine running secator ([#1823](https://github.com/freelabz/secator/issues/1823)) ([88c3c05](https://github.com/freelabz/secator/commit/88c3c054675666985c965aa24e584cfdb704579c))
* **ai:** let the web proxy resolve hostnames in fetch_url strict mode ([#1814](https://github.com/freelabz/secator/issues/1814)) ([c168cfe](https://github.com/freelabz/secator/commit/c168cfee3fa618486036e3982646f31ec1bee366))
* **ai:** mask sensitive values next to escapes in serialized text ([#1799](https://github.com/freelabz/secator/issues/1799)) ([3c844ac](https://github.com/freelabz/secator/commit/3c844ac8c847881048ecca7dbd626a611972fb6b))
* **ai:** nudge once when a reply announces work without calling a tool ([#1819](https://github.com/freelabz/secator/issues/1819)) ([85da3a6](https://github.com/freelabz/secator/commit/85da3a695468a7b8a36e49a4e4e0fd57f2b2d034))
* **ai:** require a one-line progress note with every tool call ([#1817](https://github.com/freelabz/secator/issues/1817)) ([9618871](https://github.com/freelabz/secator/commit/9618871277181932a06e1f47875ebbc51dcd7986))
* **ai:** run shell commands through run_shell only ([#1797](https://github.com/freelabz/secator/issues/1797)) ([7e9fe30](https://github.com/freelabz/secator/commit/7e9fe30fb0b1a3c142b703a61504096c0222dfd7))
* **ai:** show the model how to write shell targets literally ([#1809](https://github.com/freelabz/secator/issues/1809)) ([793de9a](https://github.com/freelabz/secator/commit/793de9a0b6851ab476207f4b769ffa989c3321e4))
* **ai:** surface model refusals and empty responses, add an opt-in fallback model ([#1810](https://github.com/freelabz/secator/issues/1810)) ([d74b527](https://github.com/freelabz/secator/commit/d74b5279f9c8da1c383ea2de95e55b64130cfd1d))
* **celery:** replace addons.mongodb.enabled with celery.result_extended ([#1786](https://github.com/freelabz/secator/issues/1786)) ([137e6af](https://github.com/freelabz/secator/commit/137e6afe8142399254f6ecdd5f23b2274a824e14))
* **runners:** keep has_parent when a child task runs in a worker ([#1793](https://github.com/freelabz/secator/issues/1793)) ([830c3c7](https://github.com/freelabz/secator/commit/830c3c753ad1464add2f8640c4d76fce39772e69))
* **runners:** quote {target} when substituted into option values ([#1796](https://github.com/freelabz/secator/issues/1796)) ([3b94b6f](https://github.com/freelabz/secator/commit/3b94b6f6cfeeb320b129318de9fcc57b996b6f17))
* **runners:** skip targets that start with '-' ([#1798](https://github.com/freelabz/secator/issues/1798)) ([0f01471](https://github.com/freelabz/secator/commit/0f01471d4c9337a25c1b86848f455d2e0118481d))
* **search_vulns:** name GitHub exploits by user/repo ([#1794](https://github.com/freelabz/secator/issues/1794)) ([f9f98e4](https://github.com/freelabz/secator/commit/f9f98e4be7d286a99c8c4412945dc50e8ca884fd))
* share one remote fetch helper and key URL wordlist caches by URL ([#1800](https://github.com/freelabz/secator/issues/1800)) ([c907ac3](https://github.com/freelabz/secator/commit/c907ac36ede1e4cb250c93e5b56292933666b6b6))
* **tasks:** keep secret scanner inputs inside the run folder ([#1804](https://github.com/freelabz/secator/issues/1804)) ([78894cd](https://github.com/freelabz/secator/commit/78894cdb7cf154ebe9a223e3ad3a08428d838f96))
* **tui:** mark the last task of a batch done before the next model call ([#1827](https://github.com/freelabz/secator/issues/1827)) ([e3d4e01](https://github.com/freelabz/secator/commit/e3d4e014fb943224d607eef44b5d0adf5b104c34))
* **tui:** space info, warning and error lines from surrounding output ([#1828](https://github.com/freelabz/secator/issues/1828)) ([55d682f](https://github.com/freelabz/secator/commit/55d682f0cb1dddbcef0543984a0c579731a113e7))

## [0.58.1](https://github.com/freelabz/secator/compare/v0.58.0...v0.58.1) (2026-11-29)


### Bug Fixes

* **ai:** apply a mode switch sent with a steer or answer to the live run ([#1792](https://github.com/freelabz/secator/issues/1792)) ([4756b11](https://github.com/freelabz/secator/commit/4756b11ae10c1f8ea554dc3e51daf05bb28b4ec1))
* **ai:** stop warning on every run when litellm has no model info ([#1785](https://github.com/freelabz/secator/issues/1785)) ([ce01bf1](https://github.com/freelabz/secator/commit/ce01bf1a65fbddfae8d511ee240f783561dc0171))
* **runners:** tolerate runner state missing from older-release pickles ([#1789](https://github.com/freelabz/secator/issues/1789)) ([d13728b](https://github.com/freelabz/secator/commit/d13728b93232c4be2b389f68ca6ea06615e8fc94))

## [0.58.0](https://github.com/freelabz/secator/compare/v0.57.1...v0.58.0) (2026-11-28)


### Features

* **ai:** add OAuth2 authentication ([#1774](https://github.com/freelabz/secator/issues/1774)) ([74d0ff8](https://github.com/freelabz/secator/commit/74d0ff8420e9b4f61441360984c0d2553858963b))
* **ai:** show every model, quick re-runs and OAuth2 sign-in in ai setup ([#1776](https://github.com/freelabz/secator/issues/1776)) ([f60c13f](https://github.com/freelabz/secator/commit/f60c13fe249d1200ba7dcc45b86d7c006044f466))


### Bug Fixes

* **ai:** do not send name on tool messages ([#1777](https://github.com/freelabz/secator/issues/1777)) ([3b3e2a4](https://github.com/freelabz/secator/commit/3b3e2a429662578a7b5075082407779a33de00af))
* **ai:** drop unsupported temperature, clear empty-choices error, verify before saving setup ([#1772](https://github.com/freelabz/secator/issues/1772)) ([67dd16e](https://github.com/freelabz/secator/commit/67dd16eb32525f956c2eb8eeeba0211cd1216755))
* **ai:** harden OAuth2 token flow and default the token URL ([#1779](https://github.com/freelabz/secator/issues/1779)) ([e7dd8eb](https://github.com/freelabz/secator/commit/e7dd8eb6312bb94855511f870893019d66197ee3))
* **ai:** keep tool-call turns free of empty content ([#1778](https://github.com/freelabz/secator/issues/1778)) ([40d8953](https://github.com/freelabz/secator/commit/40d8953bb62316b22d740244c3675b2936814d81))
* **ai:** raise the last error when call_llm retries run out ([#1783](https://github.com/freelabz/secator/issues/1783)) ([1aa7255](https://github.com/freelabz/secator/commit/1aa72552d285439a999cff3eccb9f71efd9f9632))
* **ai:** require an explicit OAuth2 token URL ([#1780](https://github.com/freelabz/secator/issues/1780)) ([bf6ed0c](https://github.com/freelabz/secator/commit/bf6ed0c666c72c90716474618b2ca25de057efcb))
* **tui:** show external AI tool calls as tool cards ([#1782](https://github.com/freelabz/secator/issues/1782)) ([e870b03](https://github.com/freelabz/secator/commit/e870b037e7bee789c3a118b86097ffca7bcead31))

## [0.57.1](https://github.com/freelabz/secator/compare/v0.57.0...v0.57.1) (2026-11-26)


### Bug Fixes

* **ai:** do not redeliver an ai task lost with its worker ([#1759](https://github.com/freelabz/secator/issues/1759)) ([57b46a8](https://github.com/freelabz/secator/commit/57b46a808c14a059f3e39ad3e6cc0490adcd2636))
* **config:** validate and coerce SECATOR_* environment overrides ([#1766](https://github.com/freelabz/secator/issues/1766)) ([80c29bf](https://github.com/freelabz/secator/commit/80c29bf45fa183a71a76e95b6a35e8fab6a3f11c))
* **config:** wire config options that had no effect ([#1768](https://github.com/freelabz/secator/issues/1768)) ([926af7e](https://github.com/freelabz/secator/commit/926af7e75b862eee90658f80c1fe5c4b23ce2560))
* **output_types:** handle None value and match in Tag.__rich__ ([#1761](https://github.com/freelabz/secator/issues/1761)) ([fd924af](https://github.com/freelabz/secator/commit/fd924af35772aa0adf06f1ac371137acbe101cd2))
* **output:** render bracketed text literally in warnings and escaped strings ([#1758](https://github.com/freelabz/secator/issues/1758)) ([2631352](https://github.com/freelabz/secator/commit/26313528c316d9831f68e5bbf2ef81a9d960dd80))
* **tui:** show web_search and fetch_url calls in the ai TUI ([#1764](https://github.com/freelabz/secator/issues/1764)) ([1960f7b](https://github.com/freelabz/secator/commit/1960f7b2489b344022a7747babbd992a6e45f386))

## [0.57.0](https://github.com/freelabz/secator/compare/v0.56.1...v0.57.0) (2026-11-26)


### Features

* **ai:** /help and /model-view commands in the TUI ([#1726](https://github.com/freelabz/secator/issues/1726)) ([150cca0](https://github.com/freelabz/secator/commit/150cca03839bc9865f7c95994a00299311321826))
* **ai:** get_runner and stop_runner tools ([#1746](https://github.com/freelabz/secator/issues/1746)) ([35e6330](https://github.com/freelabz/secator/commit/35e63306e20ed0e93568744dfedc007aec5be8fd))
* **ai:** monitor verifies grouped findings; query grouping by entity key for every type ([#1708](https://github.com/freelabz/secator/issues/1708)) ([4026ffc](https://github.com/freelabz/secator/commit/4026ffccff6820504db9f2b4b95e877260b9dd68))
* canonical technology identity across tasks (catalog-driven vendor:product key) ([#1724](https://github.com/freelabz/secator/issues/1724)) ([51aeb98](https://github.com/freelabz/secator/commit/51aeb98df58e7fa21aa368f0143e7e8b7d92ed2c))
* check for secator and data file updates at startup ([#1752](https://github.com/freelabz/secator/issues/1752)) ([d3f1167](https://github.com/freelabz/secator/commit/d3f1167f39c732301e2493d19b9d8b0d2e6ae07e))
* driver hook phases and on_item_update event ([#1633](https://github.com/freelabz/secator/issues/1633)) ([5bd4e95](https://github.com/freelabz/secator/commit/5bd4e95b6f28c571c271919505ba1872c54643b2))
* name CVE vulnerabilities from the vulnamer dataset ([#1719](https://github.com/freelabz/secator/issues/1719)) ([ebfd826](https://github.com/freelabz/secator/commit/ebfd826e82f5fefa5b4d950c842c52659163a468))
* **search_vulns:** query by CPE when the technology has one ([#1733](https://github.com/freelabz/secator/issues/1733)) ([953ec26](https://github.com/freelabz/secator/commit/953ec2671ada83db5408ec815cbf7b802e0c38be))


### Bug Fixes

* **ai:** accept ISO 8601 / epoch / $date values for datetime finding fields ([#1736](https://github.com/freelabz/secator/issues/1736)) ([13d23fd](https://github.com/freelabz/secator/commit/13d23fdbd8a205915be9e11d79bca811ac1152e6))
* **ai:** an interrupted tool call reads as "not run", not "acknowledged" ([#1715](https://github.com/freelabz/secator/issues/1715)) ([99a749d](https://github.com/freelabz/secator/commit/99a749d3d9b9b22069c2635ca310852b9a45dc2e))
* **ai:** apply scope checks to commands run through docker/podman ([#1740](https://github.com/freelabz/secator/issues/1740)) ([bd2606a](https://github.com/freelabz/secator/commit/bd2606a778de6a1676904598548fcd52c16ba039))
* **ai:** close a run's unanswered prompts when the run ends ([#1720](https://github.com/freelabz/secator/issues/1720)) ([43529f4](https://github.com/freelabz/secator/commit/43529f4b08d7933abd8a9a1908c1c883e7990ba6))
* **ai:** decrypt placeholders when resuming a chat ([#1751](https://github.com/freelabz/secator/issues/1751)) ([ba4d912](https://github.com/freelabz/secator/commit/ba4d9129f475e519bbcbedf803793a73cec797af))
* **ai:** dispatch chunked child tasks, keep the worker alive while an in-process child ends ([#1695](https://github.com/freelabz/secator/issues/1695)) ([9c93fc8](https://github.com/freelabz/secator/commit/9c93fc8ba68eeabbe1e755160b0df7926debe8cd))
* **ai:** drop obsolete isolation instructions from the prompts ([#1738](https://github.com/freelabz/secator/issues/1738)) ([2751f56](https://github.com/freelabz/secator/commit/2751f564ffc188969328bcff43ec74bf75c43fac))
* **ai:** encrypt whole values only, never parts of a longer value ([#1723](https://github.com/freelabz/secator/issues/1723)) ([f66f991](https://github.com/freelabz/secator/commit/f66f991fcfd7e1724adeab9c6058160699dadcf0))
* **ai:** end the task when it is revoked during a tool call ([#1698](https://github.com/freelabz/secator/issues/1698)) ([23611f3](https://github.com/freelabz/secator/commit/23611f3aedbe915fa8d7d923507e1223b66fe83b))
* **ai:** keep the URL host when its port is malformed; allow sandbox loopback for isolated shells ([#1687](https://github.com/freelabz/secator/issues/1687)) ([b06803e](https://github.com/freelabz/secator/commit/b06803e85f2def6c8095bdae7c1f25a9eb885279))
* **ai:** load every BaseTool subclass from a tool file; accept globs in extra_tools ([#1699](https://github.com/freelabz/secator/issues/1699)) ([bc2c438](https://github.com/freelabz/secator/commit/bc2c4380f1c1940ab1edcfb38d9f18296377d86a))
* **ai:** name the annotated finding readably in add_note results ([#1725](https://github.com/freelabz/secator/issues/1725)) ([43e5d77](https://github.com/freelabz/secator/commit/43e5d77aa07cc79c3da8d775c448ee6ad46b251e))
* **ai:** never bypass scope decisions; write targets literally ([#1694](https://github.com/freelabz/secator/issues/1694)) ([35c4226](https://github.com/freelabz/secator/commit/35c422651362269c88f58f94b0e1d77b7d89c1b1))
* **ai:** persist the placeholder map before each model call; encrypt the intent prompt ([#1716](https://github.com/freelabz/secator/issues/1716)) ([66cb3ae](https://github.com/freelabz/secator/commit/66cb3ae2b332316ebb50e662b02c7e535aa16b44))
* **ai:** raw --show-prompt output on stdout and AI context files in subfolders ([#1731](https://github.com/freelabz/secator/issues/1731)) ([76dbacc](https://github.com/freelabz/secator/commit/76dbaccbffd86eaa3b800a7e0cb41f86044b1623))
* **ai:** resume crash on sessions without a report file, loading state while listing sessions ([#1709](https://github.com/freelabz/secator/issues/1709)) ([f20dac9](https://github.com/freelabz/secator/commit/f20dac9f1dbfaf2e252186744d63d238e7400472))
* **ai:** resume lists only the active workspace's chats and writes one report ([#1750](https://github.com/freelabz/secator/issues/1750)) ([43d48e0](https://github.com/freelabz/secator/commit/43d48e01b1973a68092d8882d68b584e1e08994b))
* **ai:** run in-process child tasks under any Celery pool ([#1732](https://github.com/freelabz/secator/issues/1732)) ([4e9d9a9](https://github.com/freelabz/secator/commit/4e9d9a9a80d3eb2019654bb4893414b32650d602))
* **ai:** scroll the TUI to the latest message after sending ([#1705](https://github.com/freelabz/secator/issues/1705)) ([b9eac02](https://github.com/freelabz/secator/commit/b9eac020c0fe163b4f10d30dbe9cf36f53081f9c))
* **ai:** show start-hook errors in the ai TUI and finalize the run on quit ([#1707](https://github.com/freelabz/secator/issues/1707)) ([0b84da6](https://github.com/freelabz/secator/commit/0b84da61bba1bfde343eb835796e12a1edf97bca))
* **ai:** start the isolation sandbox with the default image and bootstrap packages on any distro ([#1741](https://github.com/freelabz/secator/issues/1741)) ([1c4f4e2](https://github.com/freelabz/secator/commit/1c4f4e232a87d204f616edbb66dc71c5da4bcc0d))
* auto-detect the system browser for httpx and katana ([#1634](https://github.com/freelabz/secator/issues/1634)) ([8a7c1bf](https://github.com/freelabz/secator/commit/8a7c1bf8ba2a4c8476bd89341c22f09b802fa844))
* **celery:** stopped tasks end REVOKED and queued revoked tasks never run ([#1701](https://github.com/freelabz/secator/issues/1701)) ([4650af9](https://github.com/freelabz/secator/commit/4650af92c4e07d1e4d5410f8f4f77ed563c95551))
* clearer abandon message when the worker exits before acking ([#1711](https://github.com/freelabz/secator/issues/1711)) ([e363613](https://github.com/freelabz/secator/commit/e3636133e6e2263edfee5b31f9fe14f3462c27cf))
* **cli:** list only the current workspace's reports by default, most recent last ([#1703](https://github.com/freelabz/secator/issues/1703)) ([eb6ef68](https://github.com/freelabz/secator/commit/eb6ef68aa4cb8aa14aa720fc7437a6c787ee2ba8))
* **config:** mask secrets when displaying the config ([#1706](https://github.com/freelabz/secator/issues/1706)) ([b437e74](https://github.com/freelabz/secator/commit/b437e741abf88ea3a9b4f24b8f146a2a52939eff))
* **hooks:** clear api driver errors and configurable retries for transient failures ([#1702](https://github.com/freelabz/secator/issues/1702)) ([5b49718](https://github.com/freelabz/secator/commit/5b49718b33ed780dab314ee4d83f274c21cc3659))
* include the CVE names dataset in the startup update check ([#1754](https://github.com/freelabz/secator/issues/1754)) ([936306b](https://github.com/freelabz/secator/commit/936306b0b5f70ccf9476bcf5178709d1d9d100e0))
* **katana:** keep crawls on the target host by default ([#1691](https://github.com/freelabz/secator/issues/1691)) ([90c185e](https://github.com/freelabz/secator/commit/90c185e02e4523f4b48169f271280a4b3442dd6c))
* normalize vulnerability severities and stop caching failed CVE lookups ([#1718](https://github.com/freelabz/secator/issues/1718)) ([f65da12](https://github.com/freelabz/secator/commit/f65da129ff018b8c3440309c0d6763c7f05f064b))
* **output:** show one CPE and a count in vulnerability lines ([#1753](https://github.com/freelabz/secator/issues/1753)) ([d57e58b](https://github.com/freelabz/secator/commit/d57e58b8f0d8fe266c834c4bcd333f646ab3d447))
* **query:** align update count and query operators across backends ([#1676](https://github.com/freelabz/secator/issues/1676)) ([9118773](https://github.com/freelabz/secator/commit/9118773b9a68ac02002fa49fda348fa95e6971c6))
* **query:** fail clearly when the api backend's key is missing or rejected ([#1688](https://github.com/freelabz/secator/issues/1688)) ([87e6b51](https://github.com/freelabz/secator/commit/87e6b51457ae9d1b11174b2d60cb8620e6f73ccb))
* **query:** order grouped findings by a coerced _timestamp ([#1680](https://github.com/freelabz/secator/issues/1680)) ([73f7f24](https://github.com/freelabz/secator/commit/73f7f24727edee23d29f4fba490ca4d9514dfa6b))
* **query:** read only the matching types, in one pass on json, for q --group/--sort/--count/--uniq ([#1735](https://github.com/freelabz/secator/issues/1735)) ([c99082b](https://github.com/freelabz/secator/commit/c99082b3309368c926b5b747ebb7375fcec741f1))
* quote report paths in commands and restrict report folder names to a safe allowlist ([#1722](https://github.com/freelabz/secator/issues/1722)) ([c8bd582](https://github.com/freelabz/secator/commit/c8bd582ae6bed88fd619d36f25af46e7a87fc118))
* **runner:** report a skipped task as Info, not Warning ([#1712](https://github.com/freelabz/secator/issues/1712)) ([6abe0d3](https://github.com/freelabz/secator/commit/6abe0d3e10467cce99dc7fe201d60d86a6aa79d2))
* **runners:** run on_cmd_done hooks when a task is cancelled (CTRL+C) ([#1409](https://github.com/freelabz/secator/issues/1409)) ([5a233cc](https://github.com/freelabz/secator/commit/5a233cc89fbbec783f6ce22e4e4c0c676993db85))
* **scope:** enforce scope on task output, not just input ([#1395](https://github.com/freelabz/secator/issues/1395)) ([a6ccf61](https://github.com/freelabz/secator/commit/a6ccf61b3f43655dc2b8d2b19cb2f916a069b73a))
* **search_vulns:** keep a readable service_name when querying by CPE ([#1756](https://github.com/freelabz/secator/issues/1756)) ([6d5e6b4](https://github.com/freelabz/secator/commit/6d5e6b4f0a4352b681de8e3367ef66d82d0c5b4c))


### Performance Improvements

* **dedup:** group equal findings by compare key instead of a pairwise scan ([#1728](https://github.com/freelabz/secator/issues/1728)) ([fc88916](https://github.com/freelabz/secator/commit/fc889161a09a8037384019bc429d89ea144fee83))
* **runner:** throttle on_interval runner updates for every driver ([#1729](https://github.com/freelabz/secator/issues/1729)) ([c89c680](https://github.com/freelabz/secator/commit/c89c6809c588225ed4cf22f395dc2dd1c2afbddf))

## [0.56.1](https://github.com/freelabz/secator/compare/v0.56.0...v0.56.1) (2026-11-19)


### Bug Fixes

* **ai:** copy TUI selections to the system clipboard, not just the app ([#1681](https://github.com/freelabz/secator/issues/1681)) ([8c5d53f](https://github.com/freelabz/secator/commit/8c5d53f13acad8da3ea14e80498e2df88684561f))
* **ai:** subagent usage accounting, model inheritance and per-run cap ([#1696](https://github.com/freelabz/secator/issues/1696)) ([65a4dba](https://github.com/freelabz/secator/commit/65a4dbafe2f3f795ca9ce19e4338611c18eb529d))
* **celery:** kill-after-task ignores in-process child tasks, targets the right process, stops consuming ([#1697](https://github.com/freelabz/secator/issues/1697)) ([abd1c1c](https://github.com/freelabz/secator/commit/abd1c1ca2a1f239a1f9c97e73badcbd02c35d94b))
* **cli:** accept `-driver` on workspace, query and report commands ([#1685](https://github.com/freelabz/secator/issues/1685)) ([ac50f04](https://github.com/freelabz/secator/commit/ac50f047246bfad75635b831bf2dae0ea337c4ab))
* **droopescan:** start on Python 3.12+ and flag crashing tools in health ([#1686](https://github.com/freelabz/secator/issues/1686)) ([a425495](https://github.com/freelabz/secator/commit/a4254954551506cbdff899c1510ea52be0a5e558))
* **installer:** don't self-symlink source-built binaries; pass musl RUSTFLAGS via env ([#1678](https://github.com/freelabz/secator/issues/1678)) ([9caacdd](https://github.com/freelabz/secator/commit/9caacddd9ac6f88384ff13ac81b1d77dfbddd7ee))
* **query:** stop the api backend from forcing `_tagged: True` ([#1683](https://github.com/freelabz/secator/issues/1683)) ([09be740](https://github.com/freelabz/secator/commit/09be740c3e0c40518ca02af158b0313e1a3f5c4a))
* **search_vulns:** drop CVEs matched on the general product only ([#1690](https://github.com/freelabz/secator/issues/1690)) ([bdabf41](https://github.com/freelabz/secator/commit/bdabf4178a812d9b1541d5635b1f335d11c0be9c))


### Performance Improvements

* **query:** speed up --group and workspace list on the json backend ([#1682](https://github.com/freelabz/secator/issues/1682)) ([be574ec](https://github.com/freelabz/secator/commit/be574ecddde96bb21a3f3a13fab038570c1da66f))

## [0.56.0](https://github.com/freelabz/secator/compare/v0.55.0...v0.56.0) (2026-11-16)


### Features

* **ai:** optional strict SSRF mode and dedicated web proxy for fetch_url ([#1660](https://github.com/freelabz/secator/issues/1660)) ([c7ce9a3](https://github.com/freelabz/secator/commit/c7ce9a346f15486bb6cae6835bd125d28acbd618))
* **hooks:** add on_run_end hook and celery_events driver ([#1650](https://github.com/freelabz/secator/issues/1650)) ([b03446c](https://github.com/freelabz/secator/commit/b03446c0fac79604b46723f197f5bdb9e1ed63a9))


### Bug Fixes

* **ai:** copy TUI selection to the clipboard and keep Ctrl+C from quitting ([#1663](https://github.com/freelabz/secator/issues/1663)) ([dfae64c](https://github.com/freelabz/secator/commit/dfae64c7f6d7da16d3061f4a0d402f207fb77299))
* **ai:** custom tool results reach the model; config env list and notice fixes ([#1662](https://github.com/freelabz/secator/issues/1662)) ([a1335b0](https://github.com/freelabz/secator/commit/a1335b0930f9cfb06e5595b9c32e1a68a0b18f0c))
* **ai:** keep path checks on //-prefixed paths, scope host:port and IPv6 shell targets ([#1673](https://github.com/freelabz/secator/issues/1673)) ([0c146df](https://github.com/freelabz/secator/commit/0c146dfce31daac93a84355e7ff06c552464fa03))
* **ai:** never expose the placeholder map to the model ([#1675](https://github.com/freelabz/secator/issues/1675)) ([0049a52](https://github.com/freelabz/secator/commit/0049a5285149bca349c57194b78b10db8efc1bb9))
* **ai:** replay resumed sessions like the live view ([#1666](https://github.com/freelabz/secator/issues/1666)) ([c8b6a2e](https://github.com/freelabz/secator/commit/c8b6a2e2d50c7cf88fca2fc014a404e1f36e6ab4))
* **ai:** restore the sensitive-data placeholder map on every resume ([#1665](https://github.com/freelabz/secator/issues/1665)) ([5bf8b43](https://github.com/freelabz/secator/commit/5bf8b4341b4d0dd798f99f4a14982e8ed8421416))
* **ai:** save the local session at every end of turn, atomically ([#1664](https://github.com/freelabz/secator/issues/1664)) ([19565b8](https://github.com/freelabz/secator/commit/19565b80c54b471ae195820175148df1afd10714))
* **ai:** treat UNC and scheme host arguments as shell targets, not paths ([#1653](https://github.com/freelabz/secator/issues/1653)) ([1e23e3e](https://github.com/freelabz/secator/commit/1e23e3e558d90df5a691fd221638ecd7039fd122))
* **deps:** let celery resolve the redis client for the redis addon ([#1656](https://github.com/freelabz/secator/issues/1656)) ([eaf7a5c](https://github.com/freelabz/secator/commit/eaf7a5c382add948895e48022e0deba0a6f7e90c))
* **docker:** build x8 against OpenSSL 3 on Arch ([#1661](https://github.com/freelabz/secator/issues/1661)) ([6ad485d](https://github.com/freelabz/secator/commit/6ad485db5b4dfb4864a627c5ba181607f32450ba))
* **docker:** build x8 against OpenSSL 3 on the osx image ([#1671](https://github.com/freelabz/secator/issues/1671)) ([b4f7f8b](https://github.com/freelabz/secator/commit/b4f7f8b59e37aa2e0016de6fc16a9d4100cb839f))
* **query:** read back and write finding updates on the json and api backends ([#1667](https://github.com/freelabz/secator/issues/1667)) ([78ee15d](https://github.com/freelabz/secator/commit/78ee15d400dd2682ff88e6f3a8b17ba9a553974d))
* **url:** set is_root for URLs on non-default ports ([#1648](https://github.com/freelabz/secator/issues/1648)) ([6b72123](https://github.com/freelabz/secator/commit/6b72123cb2b69f8e4af64b61c3e49e6d55b70579))


### Performance Improvements

* **mongodb:** project the tag_duplicates baseline to dedup fields ([#1651](https://github.com/freelabz/secator/issues/1651)) ([7ef03ef](https://github.com/freelabz/secator/commit/7ef03ef1f07ccd3a3abb70b6ed75974e7043a2f5))

## [0.55.0](https://github.com/freelabz/secator/compare/v0.54.1...v0.55.0) (2026-11-13)


### Features

* add human-friendly display names to configs and tasks ([#1610](https://github.com/freelabz/secator/issues/1610)) ([5cd9ca3](https://github.com/freelabz/secator/commit/5cd9ca3bed38f18b46a388abd1d1c8c13d1a50c3))
* **ai:** add a "contribute" AI mode for authoring tasks/workflows/scans ([#1605](https://github.com/freelabz/secator/issues/1605)) ([fd53f2a](https://github.com/freelabz/secator/commit/fd53f2a9b3cf4da23361aac40a0a639e8ea83263))
* **ai:** add a &lt;mode&gt; block to scan + exploit (per-mode consistency) ([#1612](https://github.com/freelabz/secator/issues/1612)) ([81e52e8](https://github.com/freelabz/secator/commit/81e52e8e3d1e1a61d6a5638d59ae6cd6767f66a6))
* **ai:** add bounded `monitor` AI mode — re-validate & clean the attack surface ([#1487](https://github.com/freelabz/secator/issues/1487)) ([38cdee9](https://github.com/freelabz/secator/commit/38cdee919769f84bd04228c935ae46e343abed29))
* **ai:** add_note tool — annotate a finding across all drivers ([#1613](https://github.com/freelabz/secator/issues/1613)) ([d9ee12b](https://github.com/freelabz/secator/commit/d9ee12b808f3c75ae62379e92ade29c5fedd86b5))


### Performance Improvements

* **query:** skip full OutputType rehydration for --group on local driver ([#1509](https://github.com/freelabz/secator/issues/1509)) ([ce9dab9](https://github.com/freelabz/secator/commit/ce9dab9b99e137465d3dc3fcaffbb77a2cb336e7))


### Documentation

* proxy / Tor usage + fix stale default-proxy references ([#1614](https://github.com/freelabz/secator/issues/1614)) ([8411453](https://github.com/freelabz/secator/commit/841145349e146e90ab11846992f5c9ad64ecde7a))

## [0.54.1](https://github.com/freelabz/secator/compare/v0.54.0...v0.54.1) (2026-11-13)


### Bug Fixes

* **httpx:** parse tech names containing dots ([#1639](https://github.com/freelabz/secator/issues/1639)) ([f61378d](https://github.com/freelabz/secator/commit/f61378db483be78bef0b0dc9842b58075680787b))
* **tui:** choice panel focus handling and dismiss button ([#1642](https://github.com/freelabz/secator/issues/1642)) ([7f5c55c](https://github.com/freelabz/secator/commit/7f5c55cb55d501df75df8b7a3d41bcb007e412c7))
* **tui:** cut relayouts when expanding/collapsing runner panels ([#1632](https://github.com/freelabz/secator/issues/1632)) ([67a0f92](https://github.com/freelabz/secator/commit/67a0f920b3dfb0ada70d8729d35ac9ac430f8fe4))
* **tui:** resume ai after escaping a question ([#1641](https://github.com/freelabz/secator/issues/1641)) ([7b8cf3e](https://github.com/freelabz/secator/commit/7b8cf3edc440d438cad3284a92a36c70efd36394))

## [0.54.0](https://github.com/freelabz/secator/compare/v0.53.4...v0.54.0) (2026-11-10)


### Features

* **ai:** add a "research" AI mode for PoC investigation ([#1604](https://github.com/freelabz/secator/issues/1604)) ([8e5fc0f](https://github.com/freelabz/secator/commit/8e5fc0f5b0ceeb3a572d7822748cef3bec8556cf))
* **ai:** user-provided AI context files appended to the system prompt ([#1598](https://github.com/freelabz/secator/issues/1598)) ([863fe04](https://github.com/freelabz/secator/commit/863fe04493e20e51eb516d036d7027d4109119f2))
* **output-types:** carry is_false_positive/confidence/confidence_nb on all finding types ([#1489](https://github.com/freelabz/secator/issues/1489)) ([2c80066](https://github.com/freelabz/secator/commit/2c800661c402cb2fcdcd08d8e066279f4d462725))
* **tasks,workflows:** add multiple tasks and workflows ([#1512](https://github.com/freelabz/secator/issues/1512)) ([1582c16](https://github.com/freelabz/secator/commit/1582c1632528e779b049cef1c0a0a7f4827e2ed2))
* **tasks,workflows:** integrate netexec/JMX/RMI/registry/CMS tasks + workflows ([#1512](https://github.com/freelabz/secator/issues/1512)) ([#1599](https://github.com/freelabz/secator/issues/1599)) ([5eb8580](https://github.com/freelabz/secator/commit/5eb858042c159d4158f0cda89d6a3140c9672eea))


### Bug Fixes

* **ai:** guardrail fail-closes on a URL target with a bad port; allow loopback labs when isolated ([#1607](https://github.com/freelabz/secator/issues/1607)) ([8e86eda](https://github.com/freelabz/secator/commit/8e86eda957f16638eb1ad10720a74fb130f1ab07))
* **ai:** route `--resume` session picker through the TUI backend ([#1597](https://github.com/freelabz/secator/issues/1597)) ([7437057](https://github.com/freelabz/secator/commit/7437057d24c40aea9dfd21f0c6ad533a8fd836f2))
* **beanshooter,rmg:** download jar to bin dir so platform Docker builds pass ([#1609](https://github.com/freelabz/secator/issues/1609)) ([05a89ef](https://github.com/freelabz/secator/commit/05a89ef955356947bd6c278f23d5f5a912e1b56d))
* **canary:** rewrite dropped-off-canary comments (integrated→dropped) ([#1620](https://github.com/freelabz/secator/issues/1620)) ([8394a93](https://github.com/freelabz/secator/commit/8394a93f399df6c286cebfd754a39b23e9a8436f))
* **canary:** trust in-repo-branch PRs (author_association unreliable under GITHUB_TOKEN) ([#1619](https://github.com/freelabz/secator/issues/1619)) ([14d0b23](https://github.com/freelabz/secator/commit/14d0b23ea8a7a349e512e6a3f2797c4f97186c7e))
* clone testssl.sh from testssl/ org (drwetter repo no longer serves refs) ([#1625](https://github.com/freelabz/secator/issues/1625)) ([3624bbd](https://github.com/freelabz/secator/commit/3624bbd895b3ab78e850312768f9bd2602f1c346))
* **docker:** build pyenv Python against openssl-3 on Arch-based images ([#1635](https://github.com/freelabz/secator/issues/1635)) ([2175f24](https://github.com/freelabz/secator/commit/2175f2441695e7d73ebf23c04d2ae6ea62f23438))
* **docker:** bump pinned Go to 1.26.10 to avoid toolchain auto-download ([#1637](https://github.com/freelabz/secator/issues/1637)) ([00ef2de](https://github.com/freelabz/secator/commit/00ef2def27bb9483d35078f50a3afc8185cdd695))
* **tasks:** address post-merge review of [#1599](https://github.com/freelabz/secator/issues/1599) ([#1629](https://github.com/freelabz/secator/issues/1629)) ([c16694f](https://github.com/freelabz/secator/commit/c16694fc93ad45999e6486b2c418a210a2e71f06))
* **test:** seed JsonBackend from a real store in backend-parity tests ([#1615](https://github.com/freelabz/secator/issues/1615)) ([036b9ae](https://github.com/freelabz/secator/commit/036b9ae48bb9afbe989d1847e98601d87f1a040c))
* **tests:** stop silently skipping integration tasks ([#1631](https://github.com/freelabz/secator/issues/1631)) ([660c9bc](https://github.com/freelabz/secator/commit/660c9bc986bcc1d39e58cfcb9ec959e759eef2da))

## [0.53.4](https://github.com/freelabz/secator/compare/v0.53.3...v0.53.4) (2026-10-29)


### Bug Fixes

* **ai:** configurable sandbox docker network (fix slow isolated-sandbox downloads under DinD/gVisor) ([#1602](https://github.com/freelabz/secator/issues/1602)) ([c43a8b6](https://github.com/freelabz/secator/commit/c43a8b62ec8b341bcf8d670f9726d030a90a0c93))

## [0.53.3](https://github.com/freelabz/secator/compare/v0.53.2...v0.53.3) (2026-10-29)


### Bug Fixes

* **ai:** filter file/code tokens as targets; drop localhost from default deny ([#1600](https://github.com/freelabz/secator/issues/1600)) ([dc5280b](https://github.com/freelabz/secator/commit/dc5280b18bdd1d082eda273deb88576b94dfcade))

## [0.53.2](https://github.com/freelabz/secator/compare/v0.53.1...v0.53.2) (2026-10-27)


### Bug Fixes

* **ai:** validate required finding fields, coach update_finding, drop screenshot tool ([#1594](https://github.com/freelabz/secator/issues/1594)) ([c763bdb](https://github.com/freelabz/secator/commit/c763bdb2ad1724852a1220f7c5c34759981fbce0))

## [0.53.1](https://github.com/freelabz/secator/compare/v0.53.0...v0.53.1) (2026-10-27)


### Bug Fixes

* **ai:** scope list_runners by id vs name in the mongodb backend ([#1592](https://github.com/freelabz/secator/issues/1592)) ([13e019b](https://github.com/freelabz/secator/commit/13e019b4448d27df0f5d4495c75ffebdce916b3f))

## [0.53.0](https://github.com/freelabz/secator/compare/v0.52.1...v0.53.0) (2026-10-27)


### Features

* **ai:** add web_search, list_runners, fetch_url, screenshot, update_plan tools ([#1590](https://github.com/freelabz/secator/issues/1590)) ([b24abda](https://github.com/freelabz/secator/commit/b24abda1d6ff5cc6c0764d6bdb6a9bc9a1f08946))
* **ai:** custom provider / OpenAI-compatible base in `ai setup` ([#1586](https://github.com/freelabz/secator/issues/1586)) ([9da51f3](https://github.com/freelabz/secator/commit/9da51f32b9f86ee3d68e429d4517db8aae6877e7))


### Bug Fixes

* **ai:** collapse repeated action types in the subagent handback summary ([#1580](https://github.com/freelabz/secator/issues/1580)) ([14f5ae8](https://github.com/freelabz/secator/commit/14f5ae8adcc9294e5717f9ff7853fac4c7f7a6f5))
* **ai:** hydrate run_task config metadata from the task class ([#1588](https://github.com/freelabz/secator/issues/1588)) ([1e6edfd](https://github.com/freelabz/secator/commit/1e6edfdb91a4888cf32d3403b74d1480747ab621))
* **ai:** stream batch runner cards in a worker instead of buffering to the end ([#1587](https://github.com/freelabz/secator/issues/1587)) ([2ef0426](https://github.com/freelabz/secator/commit/2ef0426b143a66b7b7564a6cd7c56e8a2e9bfb69))

## [0.52.1](https://github.com/freelabz/secator/compare/v0.52.0...v0.52.1) (2026-10-22)


### Bug Fixes

* **ai:** don't re-emit the initial prompt on remote session resume ([#1578](https://github.com/freelabz/secator/issues/1578)) ([6d0e30c](https://github.com/freelabz/secator/commit/6d0e30cde6ebcb9d24fe9d11a112e334337fb7dc))

## [0.52.0](https://github.com/freelabz/secator/compare/v0.51.1...v0.52.0) (2026-10-20)


### Features

* **ai:** dismiss a follow_up/stop choice prompt to end the turn ([#1574](https://github.com/freelabz/secator/issues/1574)) ([0f86ab3](https://github.com/freelabz/secator/commit/0f86ab3c011f209509c8b6471fadcb611b2f344c))


### Bug Fixes

* **ai:** AI subagent inherits the operator's dangerous (bypass) mode ([#1573](https://github.com/freelabz/secator/issues/1573)) ([1c7170c](https://github.com/freelabz/secator/commit/1c7170cc6bb67cf492913ad126bb25f28da04388))
* **ai:** route shell stdout to its own TUI panel, not the current one ([#1572](https://github.com/freelabz/secator/issues/1572)) ([03d1e96](https://github.com/freelabz/secator/commit/03d1e96b9a837f2f9958267668f34aff10d171a7))


### Performance Improvements

* **config:** default runners.threads to a CPU-scaled value ([#1518](https://github.com/freelabz/secator/issues/1518)) ([a02d8a5](https://github.com/freelabz/secator/commit/a02d8a5f02add5753573b64fe5c0f77cfe2de452))

## [0.51.1](https://github.com/freelabz/secator/compare/v0.51.0...v0.51.1) (2026-10-19)


### Bug Fixes

* **ai:** make the TUI on_item hook picklable (module-level, not a closure) ([#1570](https://github.com/freelabz/secator/issues/1570)) ([065f96d](https://github.com/freelabz/secator/commit/065f96dc8fdb3ad84a283f505a978b3426767669))

## [0.51.0](https://github.com/freelabz/secator/compare/v0.50.0...v0.51.0) (2026-10-18)


### Features

* **ai:** track exploits as append-only ExploitAttempt findings ([#1566](https://github.com/freelabz/secator/issues/1566)) ([2fdc8e9](https://github.com/freelabz/secator/commit/2fdc8e967ef8827b68f5496750633fe167bf5c2c))


### Bug Fixes

* **ai:** grace-wait for a follow-up after a choiceless stop (no approve/deny gate) ([#1565](https://github.com/freelabz/secator/issues/1565)) ([8d8c113](https://github.com/freelabz/secator/commit/8d8c113b2d4dc76138ccf439416014a3b1107fe2))
* **ai:** upgrade litellm to 1.106.0 + add mcp dependency ([#1567](https://github.com/freelabz/secator/issues/1567)) ([94f64c3](https://github.com/freelabz/secator/commit/94f64c3cef65485219aaad8e252af9085e4bdedc))
* **docker:** chown $HOME in alpine image so source-build tools work ([#1569](https://github.com/freelabz/secator/issues/1569)) ([e8a8a46](https://github.com/freelabz/secator/commit/e8a8a4641b651dd8950adecb92a0380fc07c7aed))


### Performance Improvements

* **ci:** parallelize tests + cache tool/pip installs to cut CI time ([#1564](https://github.com/freelabz/secator/issues/1564)) ([bd77242](https://github.com/freelabz/secator/commit/bd772422d285cd7bce64b323520daed9f621fd9b))

## [0.50.0](https://github.com/freelabz/secator/compare/v0.49.2...v0.50.0) (2026-10-16)


### Features

* **ai:** animated status icons for runners (spinner / check / cross) ([#1560](https://github.com/freelabz/secator/issues/1560)) ([ff959b7](https://github.com/freelabz/secator/commit/ff959b72e110538e87cdadb2257fdf70d6636925))
* **ai:** bypassing the permission engine (dangerous) also drops scope filtering ([#1557](https://github.com/freelabz/secator/issues/1557)) ([29e06bf](https://github.com/freelabz/secator/commit/29e06bf2fddd6b343f4452410aa2dd9a94709072))
* **ai:** choice box replaces the input while active ([#1551](https://github.com/freelabz/secator/issues/1551)) ([3cbae12](https://github.com/freelabz/secator/commit/3cbae1202d15ca9b4c18a09c4ee6dad543a33f15))
* **ai:** conversation name on the top delimiter + /name to rename ([#1555](https://github.com/freelabz/secator/issues/1555)) ([c15954b](https://github.com/freelabz/secator/commit/c15954b6a5ed604509f53838bd4cdb6ec128efa0))
* **ai:** Ctrl+R background-tasks panel in the TUI ([#1563](https://github.com/freelabz/secator/issues/1563)) ([fc57c14](https://github.com/freelabz/secator/commit/fc57c140517220fc89bf33eebc7eda2b7966753e))
* **ai:** default --isolated sandbox to freelabz/secator-lite:&lt;version&gt;, configurable ([#1538](https://github.com/freelabz/secator/issues/1538)) ([c45b18a](https://github.com/freelabz/secator/commit/c45b18aae2c5c1f1358a7aaefacc37edc3fa09cf))
* **ai:** graceful stop when the agent-loop cap is hit; raise default to 100 ([#1539](https://github.com/freelabz/secator/issues/1539)) ([f74a66b](https://github.com/freelabz/secator/commit/f74a66bd211539324cc8c02f6414103c91e772a5))
* **ai:** hide input in subagent view + expandable finding-action rows ([#1543](https://github.com/freelabz/secator/issues/1543)) ([2338867](https://github.com/freelabz/secator/commit/2338867af8bd3a01c1cab668c6374af89533f30a))
* **ai:** meta bar under the TUI input (guardrails / mode / context %) ([#1553](https://github.com/freelabz/secator/issues/1553)) ([3b5c885](https://github.com/freelabz/secator/commit/3b5c88591e8ea2c4acbb72f14acd0679d0c0aa7c))
* **ai:** model-settable run_shell timeout, capped by task_max_timeout ([#1515](https://github.com/freelabz/secator/issues/1515)) ([5b160ee](https://github.com/freelabz/secator/commit/5b160ee45835b2f4ff37d4fff03de15bbdb79569))
* **ai:** orient the model to offer multi-select choices ([#1550](https://github.com/freelabz/secator/issues/1550)) ([1048c7f](https://github.com/freelabz/secator/commit/1048c7fffff32b94146134a588c26c9437e215cc))
* **ai:** paginated + grouped query_workspace to cut context ([#1517](https://github.com/freelabz/secator/issues/1517)) ([cfcef3e](https://github.com/freelabz/secator/commit/cfcef3e9db726fb53d6b4949ae256eb5bc7529a3))
* **ai:** prevent subagents from spawning nested subagents ([#1541](https://github.com/freelabz/secator/issues/1541)) ([1865329](https://github.com/freelabz/secator/commit/18653298b946087c1afb04ac7a84f9171d57faae))
* **ai:** restore CLI flows swallowed by TUI + human-readable query cards ([#1547](https://github.com/freelabz/secator/issues/1547)) ([e8b2541](https://github.com/freelabz/secator/commit/e8b2541462af7e9e602d06a6ceae24cffe3bee23))
* **ai:** route batch tasks by runner id + subagent verdict panel ([#1545](https://github.com/freelabz/secator/issues/1545)) ([a3aa4f7](https://github.com/freelabz/secator/commit/a3aa4f7c3e57e038ed5634038e0e617192b04f76))
* **ai:** session-context block + never block on interactive sudo ([#1514](https://github.com/freelabz/secator/issues/1514)) ([abfb337](https://github.com/freelabz/secator/commit/abfb3372faaf301efde758e077a5d4b5e76329c6))
* **ai:** show the command in permission prompts + render them in the input slot ([#1554](https://github.com/freelabz/secator/issues/1554)) ([209edad](https://github.com/freelabz/secator/commit/209edad4f96fe83b4f2780ced6e4329b659ff163))
* **ai:** Textual TUI for `secator x ai` (default, with `--no-tui`) ([#1521](https://github.com/freelabz/secator/issues/1521)) ([33d4946](https://github.com/freelabz/secator/commit/33d4946e4acba72cdad7b1d87817578d1ac22add))
* **ai:** unify end-of-turn on a single `stop` action ([#1540](https://github.com/freelabz/secator/issues/1540)) ([65bed12](https://github.com/freelabz/secator/commit/65bed12348b5d6e2e37a6e48b485110c8a7b4ced))
* **ai:** wire choice prompts to the input box (fill, edit, submit) ([#1549](https://github.com/freelabz/secator/issues/1549)) ([3544bdd](https://github.com/freelabz/secator/commit/3544bdda379425b534c6f98cfb9f21d1a8ade69a))
* **nuclei:** treat hang-monitor self-kill as a warning, not a task failure ([#1529](https://github.com/freelabz/secator/issues/1529)) ([035d591](https://github.com/freelabz/secator/commit/035d59107dbbc7c2151a15acf1b04670fd0c32fd))
* **query:** add --show-all flag to reveal extra vulnerability fields ([#1510](https://github.com/freelabz/secator/issues/1510)) ([c4a6d1c](https://github.com/freelabz/secator/commit/c4a6d1c67e5f25e2a8c689cdea9a0de4a16688bc))


### Bug Fixes

* **ai:** --in-scope / --out-of-scope comma-split into hosts ([#1552](https://github.com/freelabz/secator/issues/1552)) ([e9f9d4f](https://github.com/freelabz/secator/commit/e9f9d4fe41da7bc9ac22364bde60dfb484c3d850))
* **ai:** don't show a 'tool call failed' line for guardrail-blocked actions ([#1556](https://github.com/freelabz/secator/issues/1556)) ([eccdfa2](https://github.com/freelabz/secator/commit/eccdfa2fef80d6fdb0028b095a5fe8f576c2c748))
* **ai:** drop tool-results stranded after a non-tool_calls parent ([#1530](https://github.com/freelabz/secator/issues/1530)) ([267b1fb](https://github.com/freelabz/secator/commit/267b1fb6b91b5f8a2800e9786ebc035ebb368fb5))
* **ai:** expose the shfmt binary on PATH when installing the AI addon ([#1531](https://github.com/freelabz/secator/issues/1531)) ([268884a](https://github.com/freelabz/secator/commit/268884a932e3e3e8df65e25a5aa9c45e80f3eb44))
* **ai:** fence untrusted tool-result content against prompt injection ([#1528](https://github.com/freelabz/secator/issues/1528)) ([f1457ab](https://github.com/freelabz/secator/commit/f1457ab9332defe1df0cb14dc1f5b0f9880da20b))
* **ai:** hide parent status in subagent view + space out subagent rows ([#1562](https://github.com/freelabz/secator/issues/1562)) ([f734bc7](https://github.com/freelabz/secator/commit/f734bc75725c78eff2edf2efb50b823ade7670c3))
* **ai:** hold a prompt typed during TUI startup instead of losing it as a steer ([#1537](https://github.com/freelabz/secator/issues/1537)) ([e42a875](https://github.com/freelabz/secator/commit/e42a875a6a39608d3ee8767c301199c11792d5cf))
* **ai:** nest add_finding fields under a declared `fields` param ([#1525](https://github.com/freelabz/secator/issues/1525)) ([529bf8f](https://github.com/freelabz/secator/commit/529bf8f5b05aac91b98809ada2ea95e8fabf3ab9))
* **ai:** route parallel workflow/scan output to the right panel in the TUI ([#1533](https://github.com/freelabz/secator/issues/1533)) ([48ab7c8](https://github.com/freelabz/secator/commit/48ab7c8ee7a662260fe427c55e5218c7a0d5c61a))
* **ai:** stop subagent step duplication + fix parallel subagent rows ([#1544](https://github.com/freelabz/secator/issues/1544)) ([95c5b31](https://github.com/freelabz/secator/commit/95c5b31538ded6bbeaee0bd073942873e2068e27))
* **ai:** subagent inherits parent's runtime approvals ([#1542](https://github.com/freelabz/secator/issues/1542)) ([44d511e](https://github.com/freelabz/secator/commit/44d511e6c2237b5c717027539e6374f1d8759a26))
* **cli:** --help crash for runners accepting any input type; real --sort example field ([#1504](https://github.com/freelabz/secator/issues/1504)) ([75f1dbe](https://github.com/freelabz/secator/commit/75f1dbe6193be3083a3a283e135570f4de539ef3))
* **config:** don't drop sibling keys when editing a Dict field sub-key ([#1548](https://github.com/freelabz/secator/issues/1548)) ([11bb8bc](https://github.com/freelabz/secator/commit/11bb8bcab2cdfee3fdb1cc6272c2c20461955578))
* **installer:** don't prepend v to branch/SHA versions; honour config install_version override ([#1508](https://github.com/freelabz/secator/issues/1508)) ([cf9edf2](https://github.com/freelabz/secator/commit/cf9edf27bb2680821341a4bb88dab0e066e26a9b))
* **nuclei:** re-enable -hang-monitor by default (revert [#1410](https://github.com/freelabz/secator/issues/1410)) ([#1520](https://github.com/freelabz/secator/issues/1520)) ([97b5fd5](https://github.com/freelabz/secator/commit/97b5fd553acfe731626e85a833fb8be173c61292))
* **runners:** default validators to {} (not []) in async delay path ([#1559](https://github.com/freelabz/secator/issues/1559)) ([a5f40df](https://github.com/freelabz/secator/commit/a5f40df83ae05d23ac46ea090b1a033d88e1d0ff))
* **runners:** don't re-fire on_item when a sync runner backfills store items ([#1536](https://github.com/freelabz/secator/issues/1536)) ([47a68a2](https://github.com/freelabz/secator/commit/47a68a296d7077733bd984b9a521b65538caa1c8))
* **runners:** fail fast with a clear error on a missing/empty template ([#1527](https://github.com/freelabz/secator/issues/1527)) ([70b233c](https://github.com/freelabz/secator/commit/70b233c416624a0bf00410e9e0f51fc5fcd50667))
* **runners:** yield store findings when iterating a sync task/workflow ([#1524](https://github.com/freelabz/secator/issues/1524)) ([8ffd136](https://github.com/freelabz/secator/commit/8ffd136e7e55e23fa3049760397fa207506dd934))


### Performance Improvements

* **ai:** quickest token-usage wins for the ai task ([#1516](https://github.com/freelabz/secator/issues/1516)) ([2f5d1df](https://github.com/freelabz/secator/commit/2f5d1df9acd635f9d6e876b091959e9d5a9bcada))
* **report:** speed up listing reports ([#1511](https://github.com/freelabz/secator/issues/1511)) ([929c7a8](https://github.com/freelabz/secator/commit/929c7a84b06c0864e47cbed0a244d8563751ad12))


### Documentation

* **ai:** fix malformed syntax in arsenal.txt examples ([#1561](https://github.com/freelabz/secator/issues/1561)) ([c2b065e](https://github.com/freelabz/secator/commit/c2b065ef6a52adfab05f42273ece7f7bb80d47f0))

## [0.49.2](https://github.com/freelabz/secator/compare/v0.49.1...v0.49.2) (2026-10-08)


### Bug Fixes

* **ai:** allow run_subagent in exploit mode (parity with attack) ([#1498](https://github.com/freelabz/secator/issues/1498)) ([0319628](https://github.com/freelabz/secator/commit/03196282348d805b5986a09efdf0cbda70fb6cfb))
* **ai:** programmatic current-mode statement + robust same-mode change_mode ([#1499](https://github.com/freelabz/secator/issues/1499)) ([22b017c](https://github.com/freelabz/secator/commit/22b017cdfbaa25ebc433ffa03d750028fde79417))
* **ai:** subagent persistence references real mark_vuln_* tools ([#1501](https://github.com/freelabz/secator/issues/1501)) ([efdb027](https://github.com/freelabz/secator/commit/efdb027b25203ec90880227c443a7b7ed9dd90aa))
* **installer:** authenticate GitHub git clones + explain anonymous-clone refusals ([#1406](https://github.com/freelabz/secator/issues/1406)) ([e26828e](https://github.com/freelabz/secator/commit/e26828e44cf47e14fa21adfb343584c6001db9ab))
* **scope:** URL web-app grants + make secator.scope the single scope matcher ([#1433](https://github.com/freelabz/secator/issues/1433)) ([d79a38f](https://github.com/freelabz/secator/commit/d79a38f3b18c77743434b0654cd5f60eec512d2b))
* walk the task's own process tree instead of scanning every host process ([#1374](https://github.com/freelabz/secator/issues/1374)) ([#1497](https://github.com/freelabz/secator/issues/1497)) ([7311245](https://github.com/freelabz/secator/commit/7311245620abba5fdd95987ceb6a2b3e92587fe2))

## [0.49.1](https://github.com/freelabz/secator/compare/v0.49.0...v0.49.1) (2026-10-05)


### Bug Fixes

* **celery:** clear has_children on an abandoned task ([#1484](https://github.com/freelabz/secator/issues/1484)) ([ec0284e](https://github.com/freelabz/secator/commit/ec0284e95b6957e54b77fe44bba5ed74ec3ed2f5))
* **hooks:** create runner on first api driver update when id is a run-scope uuid ([#1492](https://github.com/freelabz/secator/issues/1492)) ([b5f30aa](https://github.com/freelabz/secator/commit/b5f30aa3868cc8adb780fc0683190200d34b16ee))

## [0.49.0](https://github.com/freelabz/secator/compare/v0.48.0...v0.49.0) (2026-10-04)


### Features

* **ai:** model-driven change_mode (auto self-escalation) ([#1475](https://github.com/freelabz/secator/issues/1475)) ([76ce865](https://github.com/freelabz/secator/commit/76ce865172cecdf03c65cb1168dd8fec80820e57))


### Bug Fixes

* **ai:** bare stop() ends the turn; don't re-query after a run ([#1473](https://github.com/freelabz/secator/issues/1473)) ([19546f9](https://github.com/freelabz/secator/commit/19546f962803ecbafa6d210c8626467bce069d10))
* **ai:** guardrails deny subagent / stop / change_mode as "unknown action type" ([#1480](https://github.com/freelabz/secator/issues/1480)) ([d03511f](https://github.com/freelabz/secator/commit/d03511fa880b78699e3dc6c46e6f710df16580b7))
* **ai:** normalize no-arg tool calls so a bare stop() can't raise ([#1478](https://github.com/freelabz/secator/issues/1478)) ([53a8e7b](https://github.com/freelabz/secator/commit/53a8e7bd6ff24a6ffd6000257cf1f37e819ddefe))
* **ai:** render a marked false-positive by name, not bare uuid ([#1479](https://github.com/freelabz/secator/issues/1479)) ([0da4f94](https://github.com/freelabz/secator/commit/0da4f9415c413415bd763a900af5bd5a436f4a70))
* **ai:** steer auto-chat to change_mode for writes too; drop duplicate switch Info ([#1481](https://github.com/freelabz/secator/issues/1481)) ([5978abb](https://github.com/freelabz/secator/commit/5978abba324c502e1b1e0384094862e9b7dc1921))
* **search_vulns:** don't fail install when the upstream -u version-check crashes ([#1482](https://github.com/freelabz/secator/issues/1482)) ([a025885](https://github.com/freelabz/secator/commit/a025885ba32691e8db099436d16c1abe44bcac30))
* **sshaudit:** tolerate bare-string algorithm entries in on_json_loaded ([#1476](https://github.com/freelabz/secator/issues/1476)) ([5546845](https://github.com/freelabz/secator/commit/554684527b7625c64202901d1a463742dcd8b927))

## [0.48.0](https://github.com/freelabz/secator/compare/v0.47.0...v0.48.0) (2026-10-02)


### Features

* **ai:** auto/pinned mode semantics + same-mode spawn_subagent ([#1469](https://github.com/freelabz/secator/issues/1469)) ([0729048](https://github.com/freelabz/secator/commit/0729048b9ec60bd3d3444cebe7b82beca53e9b02))


### Bug Fixes

* **nmap:** keep all IDS mass-scan ports at low confidence ([#1392](https://github.com/freelabz/secator/issues/1392)) ([242925b](https://github.com/freelabz/secator/commit/242925b62b2380f26b412085a208fe276b906782))

## [0.47.0](https://github.com/freelabz/secator/compare/v0.46.1...v0.47.0) (2026-09-30)


### Features

* **ai:** dedicated mark_vuln_exploited / mark_vuln_false_positive + update_finding tools ([#1442](https://github.com/freelabz/secator/issues/1442)) ([77a474b](https://github.com/freelabz/secator/commit/77a474bada98d53b7dee471f7fc90257a619b0b6))
* **loader:** warn on duplicate scan/workflow/task names ([#1334](https://github.com/freelabz/secator/issues/1334)) ([6e1f2fd](https://github.com/freelabz/secator/commit/6e1f2fd09465550ef12e4b7194de7b909e620d71))
* **runners:** optional worker-process utilization in the stat tree ([#1463](https://github.com/freelabz/secator/issues/1463)) ([d39966d](https://github.com/freelabz/secator/commit/d39966d10722578262d90c13a0adf0c31996ce91))


### Bug Fixes

* **ai:** subagent can read its own tool results + inherits parent's turn budget ([#1464](https://github.com/freelabz/secator/issues/1464)) ([98dd8ba](https://github.com/freelabz/secator/commit/98dd8ba93d07e3b1af617d0ce254fa0c2e8cb078))
* **installer:** health crashes when pypi is unreachable ([#1405](https://github.com/freelabz/secator/issues/1405)) ([620aec9](https://github.com/freelabz/secator/commit/620aec94240acbba05026499953f3cc1b0b62254))
* **mongodb:** the mongodb driver owns finding identity (_uuid = str(_id)) ([#1461](https://github.com/freelabz/secator/issues/1461)) ([2d976d0](https://github.com/freelabz/secator/commit/2d976d084e338dbcd7c756c248a55c831db03b0e))
* **nuclei:** stop enabling -hang-monitor by default (nuclei kills itself) ([#1410](https://github.com/freelabz/secator/issues/1410)) ([6614ebb](https://github.com/freelabz/secator/commit/6614ebbd8dde463c776037f4b44371703b8f11c6))

## [0.46.1](https://github.com/freelabz/secator/compare/v0.46.0...v0.46.1) (2026-09-28)


### Bug Fixes

* **ai:** a discovery/summary request must not auto-exploit a live target ([#1456](https://github.com/freelabz/secator/issues/1456)) ([3459407](https://github.com/freelabz/secator/commit/34594078abe86a17fea1920dd205fd5d9df7422e))
* **ai:** prettify AI types render ([#1453](https://github.com/freelabz/secator/issues/1453)) ([e824e3c](https://github.com/freelabz/secator/commit/e824e3caf55de0e16748f400f829cc3d67faf1e5))
* **ai:** subagent must persist findings + hand a clean summary back to the parent ([#1457](https://github.com/freelabz/secator/issues/1457)) ([e5ef807](https://github.com/freelabz/secator/commit/e5ef80781d576a1379b334ed1d6aebc45defcc32))
* **trufflehog:** build the pinned release tag, not upstream HEAD ([#1459](https://github.com/freelabz/secator/issues/1459)) ([6d3be05](https://github.com/freelabz/secator/commit/6d3be05eb0dbf54eb5afde96f6c92e4e97508754))
* **utils:** don't classify ambiguous short dotted-decimals (0.5) as IPs ([#1455](https://github.com/freelabz/secator/issues/1455)) ([fedf82c](https://github.com/freelabz/secator/commit/fedf82cb3bf3b9bb51bb59cc356340b492cb33d6))

## [0.46.0](https://github.com/freelabz/secator/compare/v0.45.1...v0.46.0) (2026-09-28)


### Features

* **ai:** give AI subagents their own conversation id ([#1448](https://github.com/freelabz/secator/issues/1448)) ([29412e6](https://github.com/freelabz/secator/commit/29412e646c610fadb0edf61f9eb8dc2277d5ac6b))

## [0.45.1](https://github.com/freelabz/secator/compare/v0.45.0...v0.45.1) (2026-09-27)


### Bug Fixes

* **ai,core:** force-inherit isolated to subagents + api_base credential gate + scope-regex ReDoS guard ([#1407](https://github.com/freelabz/secator/issues/1407)) ([ef439d9](https://github.com/freelabz/secator/commit/ef439d988acd2ec24a91bdea166de7b7238c7390))
* **ai:** AI feature robustness — runner keying, isolation race, local-model completion, local-driver PoC, steer consume ([#1435](https://github.com/freelabz/secator/issues/1435)) ([d373433](https://github.com/freelabz/secator/commit/d3734331cc4419a8856f0157a951519477f2a22d))
* **celery:** default redis result-backend health check to off (chord PubSubError) ([#1438](https://github.com/freelabz/secator/issues/1438)) ([533348b](https://github.com/freelabz/secator/commit/533348b70279736a5a380ca0c5dccf60b2f82fe1))
* **runner:** don't cascade workflow/scan description onto child tasks ([#1436](https://github.com/freelabz/secator/issues/1436)) ([88b9208](https://github.com/freelabz/secator/commit/88b9208bc825e9090238ad46858719b6ea2e7eef))

## [0.45.0](https://github.com/freelabz/secator/compare/v0.44.0...v0.45.0) (2026-09-24)


### Features

* **ai:** reliability, scope injection, model selection, resume + guardrail refactor ([#1431](https://github.com/freelabz/secator/issues/1431)) ([934dd89](https://github.com/freelabz/secator/commit/934dd89b4770971bed18c6cd3f3a89cea59dfe15))


### Bug Fixes

* **ai:** parse text tool-calls, fix guardrail/concurrent prompts, surface scope in prompt ([#1415](https://github.com/freelabz/secator/issues/1415)) ([e7e515c](https://github.com/freelabz/secator/commit/e7e515c95a058bb4419911bc1c1bc91ecbeca1ff))
* **ai:** stop emitting "Path does not exist" warnings on shell actions ([#1417](https://github.com/freelabz/secator/issues/1417)) ([ca5f514](https://github.com/freelabz/secator/commit/ca5f514de4e748b9fa564747454bc930f6bf12c1))
* **cli:** workspace summary crashes when a finding type is empty ([#1404](https://github.com/freelabz/secator/issues/1404)) ([c542207](https://github.com/freelabz/secator/commit/c5422072be9d4b6949582e56ab03aca4137263e0))
* **command:** CPU stats were always 0 (fresh psutil.Process has no CPU baseline) ([#1420](https://github.com/freelabz/secator/issues/1420)) ([2d56749](https://github.com/freelabz/secator/commit/2d5674913fe02113dc7308e2a064bcc3c9fa11e2))
* **mongodb:** bound tag_duplicates baseline load to prevent worker OOM ([#1394](https://github.com/freelabz/secator/issues/1394)) ([7d0d5b8](https://github.com/freelabz/secator/commit/7d0d5b84e0212d99cf7a1b69ec4826ff05ebb573))
* **tasks:** move arjun, bup and dnsx/brute off the small worker profile ([#1419](https://github.com/freelabz/secator/issues/1419)) ([9101021](https://github.com/freelabz/secator/commit/91010215afd667f633976a7d1ac6c4de2316d1b1))
* **wpscan:** run on the medium worker profile (small pool OOM-kills it) ([#1418](https://github.com/freelabz/secator/issues/1418)) ([5e05195](https://github.com/freelabz/secator/commit/5e05195be7a872e46f79604aa10d9aee4ee041aa))

## [0.44.0](https://github.com/freelabz/secator/compare/v0.43.3...v0.44.0) (2026-09-17)


### Features

* **ai:** unified AI branch (chat + resiliency + bash-runner + steer + hardening + restore + metering) ([#1288](https://github.com/freelabz/secator/issues/1288)) ([73cd04b](https://github.com/freelabz/secator/commit/73cd04bc8a820af64e6eb6b68618e82cf95e37b4))
* **cli:** secator workspace summary (template-driven findings summary) ([#1383](https://github.com/freelabz/secator/issues/1383)) ([9c99873](https://github.com/freelabz/secator/commit/9c99873af02ecb13bbf052f5480e2347f8f063b1))
* **cli:** workspace summary counts UNIQUE vulnerabilities by default ([#1385](https://github.com/freelabz/secator/issues/1385)) ([a2f3bf9](https://github.com/freelabz/secator/commit/a2f3bf97ebd61ecfa15efdd6de5f9fcd864d6d0c))
* **query:** --group flag with per-type defaults + composes with --format ([#1384](https://github.com/freelabz/secator/issues/1384)) ([a6677bd](https://github.com/freelabz/secator/commit/a6677bd3685ca08f8daaecb089489f27205eb305))
* **query:** --sort / --count / --uniq for secator q & report show ([#1381](https://github.com/freelabz/secator/issues/1381)) ([78f2e14](https://github.com/freelabz/secator/commit/78f2e14dcadab15e23d7209a7b356582cd0305b4))
* **query:** group findings by field with aggregation ([#1304](https://github.com/freelabz/secator/issues/1304)) ([4fb4884](https://github.com/freelabz/secator/commit/4fb48844cad7f3c78b9163fa3abccc780a27fee7))


### Bug Fixes

* atomic race-free task folder id allocation ([#1386](https://github.com/freelabz/secator/issues/1386)) ([5cc9989](https://github.com/freelabz/secator/commit/5cc9989224245bc0a62c2f2cc6a2459f01b209d7))
* **cli:** don't strict-fail health on generic empty-cmd runners ([#1400](https://github.com/freelabz/secator/issues/1400)) ([5628bcb](https://github.com/freelabz/secator/commit/5628bcb597eb495cf81fcdfb81f34529006719e3))
* **cli:** resolve bare `-f <field>` as a field when it matches the type name ([#1376](https://github.com/freelabz/secator/issues/1376)) ([e7cc66d](https://github.com/freelabz/secator/commit/e7cc66df96d4eba1a92cb40b44462a6faa1d71d2))
* **config:** store `queries.*` values verbatim (--save with commas/brackets) ([#1377](https://github.com/freelabz/secator/issues/1377)) ([e58abe0](https://github.com/freelabz/secator/commit/e58abe024ed40780e353b1b26dde044f1fc2c857))
* **nmap:** add --host-timeout to nmap ([#1380](https://github.com/freelabz/secator/issues/1380)) ([30158a1](https://github.com/freelabz/secator/commit/30158a185018c048bf994e0337baf2e9e7fb38fc))
* **query:** loose inequality operators ignore findings lacking the field ([#1378](https://github.com/freelabz/secator/issues/1378)) ([e226ed7](https://github.com/freelabz/secator/commit/e226ed7a1ed32e51eb0ef746d33f5e4f3400470a))
* **runners:** don't record query-task inputs as phantom Targets ([#1382](https://github.com/freelabz/secator/issues/1382)) ([f7ad73e](https://github.com/freelabz/secator/commit/f7ad73ec78c63ab50bc162e3b96bd4cda6f21a96))
* **scope:** classify underscore hostnames as hosts so scope isn't bypassed ([#1393](https://github.com/freelabz/secator/issues/1393)) ([fc1af0e](https://github.com/freelabz/secator/commit/fc1af0e172d3bf435079d53376b7e64c9bac6985))


### Performance Improvements

* **cli:** stream workspace summary queries (memory bounded) ([#1388](https://github.com/freelabz/secator/issues/1388)) ([c699656](https://github.com/freelabz/secator/commit/c6996565731faeb34b069f2ebee63be80fc82b7b))

## [0.43.3](https://github.com/freelabz/secator/compare/v0.43.2...v0.43.3) (2026-09-02)


### Bug Fixes

* **bbot:** add python dev headers to apt/dnf install prereqs ([#1369](https://github.com/freelabz/secator/issues/1369)) ([f491d05](https://github.com/freelabz/secator/commit/f491d05332181a288ed7a57b36757c7e89abd891))
* **hooks:** carry task description into PENDING doc at on_build time ([#1361](https://github.com/freelabz/secator/issues/1361)) ([fa32f58](https://github.com/freelabz/secator/commit/fa32f58bc69a3ff44aedebb020921626f096801e))
* **wpprobe:** restore -f multi-target scanning ([#1357](https://github.com/freelabz/secator/issues/1357)) ([4bc9a1c](https://github.com/freelabz/secator/commit/4bc9a1c73885433ace245272349c61ab214b0029))
* **wpscan:** install into a fixed gem dir + set GEM_HOME (fixes exegol crash [#1366](https://github.com/freelabz/secator/issues/1366)) ([#1367](https://github.com/freelabz/secator/issues/1367)) ([1b242ab](https://github.com/freelabz/secator/commit/1b242ab5a9b29295377228108e2d181b960b512d))

## [0.43.2](https://github.com/freelabz/secator/compare/v0.43.1...v0.43.2) (2026-08-25)


### Bug Fixes

* wpprobe multi-inputs broken ([#1355](https://github.com/freelabz/secator/issues/1355)) ([8a2a359](https://github.com/freelabz/secator/commit/8a2a3593bbf31d92226e8b2f7944ce46a13d9973))

## [0.43.1](https://github.com/freelabz/secator/compare/v0.43.0...v0.43.1) (2026-08-25)


### Bug Fixes

* wpprobe json parsing error ([#1212](https://github.com/freelabz/secator/issues/1212)) ([dd01985](https://github.com/freelabz/secator/commit/dd01985896f2a7eeb12eab8a79b83842aa124d86))

## [0.43.0](https://github.com/freelabz/secator/compare/v0.42.0...v0.43.0) (2026-08-24)


### Features

* **core:** promote target scope-gate to main (classifier + scope matcher + discovered-target enforcement) ([#1350](https://github.com/freelabz/secator/issues/1350)) ([a894404](https://github.com/freelabz/secator/commit/a894404dc5e82f3202ccff005f8d9bd901870381))


### Bug Fixes

* **template:** parse templates with yaml.safe_load ([#1341](https://github.com/freelabz/secator/issues/1341)) ([5f391e7](https://github.com/freelabz/secator/commit/5f391e79e69365545ed2a1559f374c976b4eb337))

## [0.42.0](https://github.com/freelabz/secator/compare/v0.41.0...v0.42.0) (2026-08-18)


### Features

* **kev:** bundle a local CISA KEV mirror as an offline fallback ([#1331](https://github.com/freelabz/secator/issues/1331)) ([4f1ff5c](https://github.com/freelabz/secator/commit/4f1ff5cdbbdff4073fa296eaaafe04bfddae8028))
* **output-types:** tag known-exploited vulnerabilities with `kev` ([#1319](https://github.com/freelabz/secator/issues/1319)) ([#1321](https://github.com/freelabz/secator/issues/1321)) ([fc1dcaf](https://github.com/freelabz/secator/commit/fc1dcaf13e02a77be7c35857dfcafd88cc5063b5))
* **security:** non-interactive sudo password for headless workers ([#1335](https://github.com/freelabz/secator/issues/1335)) ([8aa0031](https://github.com/freelabz/secator/commit/8aa0031c184b0a5a987609feae1827b62a68e71e))


### Bug Fixes

* **command:** don't crash on sudo prompt when TTY detection is wrong ([#1332](https://github.com/freelabz/secator/issues/1332)) ([#1333](https://github.com/freelabz/secator/issues/1333)) ([1ac6207](https://github.com/freelabz/secator/commit/1ac6207810d511776a87ba526977d440c2a980f0))
* **command:** tty issue dumb terminals ([#1324](https://github.com/freelabz/secator/issues/1324)) ([f5af590](https://github.com/freelabz/secator/commit/f5af59020d2067766cacaa5d20f5625d0bd8cb5f))
* **config:** allow unsetting int/float config keys ([#1320](https://github.com/freelabz/secator/issues/1320)) ([4f380c0](https://github.com/freelabz/secator/commit/4f380c06b5ea9a3b3c4150da3f865e0603f26502))
* **docker:** bump alpine runtime to 3.23 (Go 1.25.10) for tool installs ([#1330](https://github.com/freelabz/secator/issues/1330)) ([fa6c647](https://github.com/freelabz/secator/commit/fa6c64715238b93782a8aba11003014f9c270a15))
* **lint,test:** cli.py lint + deterministic empty-arg query test ([#1327](https://github.com/freelabz/secator/issues/1327)) ([7d79d91](https://github.com/freelabz/secator/commit/7d79d91dff823bac01c35b94f876d5c8810d45c9))
* **query:** allow empty ARG when a filter option is provided ([#1211](https://github.com/freelabz/secator/issues/1211)) ([6206b14](https://github.com/freelabz/secator/commit/6206b140c9789b8e0c8272cf20b38efb981c926b))
* **runners:** nested target filter dropping task inputs since [#1312](https://github.com/freelabz/secator/issues/1312) ([#1329](https://github.com/freelabz/secator/issues/1329)) ([9929ac3](https://github.com/freelabz/secator/commit/9929ac3d283afb74993de09fb965c31851b06c6d))
* **tasks:** force system OpenSSL in testssl to fix missing libproviders.so in Docker ([#1134](https://github.com/freelabz/secator/issues/1134)) ([b528cfb](https://github.com/freelabz/secator/commit/b528cfb6ca6dfcdc9288debce4fea93bb26483ea))
* **wpscan:** don't leak wpscan's version status into the finding status ([#1326](https://github.com/freelabz/secator/issues/1326)) ([428557b](https://github.com/freelabz/secator/commit/428557b2a3d7081442539bcf468634cd376e39d1))

## [0.41.0](https://github.com/freelabz/secator/compare/v0.40.1...v0.41.0) (2026-07-24)


### Features

* **query:** add --save option to secator q ([#1303](https://github.com/freelabz/secator/issues/1303)) ([37c156d](https://github.com/freelabz/secator/commit/37c156deb8c134cbb899d5fea88eff0c3583bca8))
* **runners:** store-backed results, JSON driver, streaming fan-in ([#1312](https://github.com/freelabz/secator/issues/1312)) ([93638a1](https://github.com/freelabz/secator/commit/93638a15883bebfd4686ec19e689c89bdcbc2405))


### Bug Fixes

* **grype:** update parsing for v0.115.0 output ([#1313](https://github.com/freelabz/secator/issues/1313)) ([6f6c64f](https://github.com/freelabz/secator/commit/6f6c64f1a94c83cac5376fc1894ef6aec5e2f427))
* harden Redis connection resilience (broker + result backend) ([#1317](https://github.com/freelabz/secator/issues/1317)) ([158427d](https://github.com/freelabz/secator/commit/158427dbac4f96b9f0dbfd8108258e40ed93da66))
* **query:** allow empty query in secator q ([#1302](https://github.com/freelabz/secator/issues/1302)) ([bf2fd8f](https://github.com/freelabz/secator/commit/bf2fd8f51a7d07ab8326aa9c11c387de7ba16f63))
* **target validation:** ignore all invalid targets, not just one ([#1301](https://github.com/freelabz/secator/issues/1301)) ([eae2ced](https://github.com/freelabz/secator/commit/eae2cede400f6dc522304709b2139092ddbf2183))
* **tasks:** validate bbot presets and wpprobe mode on the construction path ([#1309](https://github.com/freelabz/secator/issues/1309)) ([532c88b](https://github.com/freelabz/secator/commit/532c88b93f7ea7a2cc206a87417b283d6ff4163e))


### Performance Improvements

* **mongodb:** index-seek untagged findings in tag_duplicates (was 12s O(workspace) scan) ([#1316](https://github.com/freelabz/secator/issues/1316)) ([2504e2b](https://github.com/freelabz/secator/commit/2504e2b6ee00fdf496c0f46b8b4d901c2c4a45c5))

## [0.40.1](https://github.com/freelabz/secator/compare/v0.40.0...v0.40.1) (2026-07-08)


### Bug Fixes

* **core:** remove command info messages to not pollute self.output ([#1290](https://github.com/freelabz/secator/issues/1290)) ([ff3a1ef](https://github.com/freelabz/secator/commit/ff3a1ef55da294681e7c002cdafbded8d7fdfa60))
* **gitleaks:** set input_chunk_size to 1 ([#1291](https://github.com/freelabz/secator/issues/1291)) ([a7ea3d7](https://github.com/freelabz/secator/commit/a7ea3d7be480214ffb76e42e303059eec7b64c61))
* **output_types:** strip short content for tags ([#1292](https://github.com/freelabz/secator/issues/1292)) ([383894f](https://github.com/freelabz/secator/commit/383894f014ba311ca48c5a122b616bd8372ae45f))

## [0.40.0](https://github.com/freelabz/secator/compare/v0.39.0...v0.40.0) (2026-07-06)


### Features

* **celery:** cap worker-loss redeliveries to abandon repeatedly-killed tasks ([#1284](https://github.com/freelabz/secator/issues/1284)) ([9de0592](https://github.com/freelabz/secator/commit/9de05925a274e1981600725d30a65fe9663fd0b5))
* **hooks:** on_build — stable runner identity across redeliveries (L2) ([#1202](https://github.com/freelabz/secator/issues/1202)) ([e0b16b4](https://github.com/freelabz/secator/commit/e0b16b475c51580734bd62c1809e2ce8452d711e))
* **runners:** redact sensitive task options from serialized/printed state ([#1232](https://github.com/freelabz/secator/issues/1232)) ([0203f02](https://github.com/freelabz/secator/commit/0203f028935e053c58380060eb22217bea33ba69))
* **vulnerability:** add status field + carry-over across re-scans ([#1240](https://github.com/freelabz/secator/issues/1240)) ([60154dd](https://github.com/freelabz/secator/commit/60154ddc5f400ce7d33e5d3d0c6ecaa4b68bf4c0))


### Performance Improvements

* **runners:** route empty-results mark_started to the small pool ([#1281](https://github.com/freelabz/secator/issues/1281)) ([56866d6](https://github.com/freelabz/secator/commit/56866d693119620a8c795f21f710ca24a52b1b74))

## [0.39.0](https://github.com/freelabz/secator/compare/v0.38.0...v0.39.0) (2026-07-03)


### Features

* **vulnerability:** add status field + carry-over across re-scans ([#1209](https://github.com/freelabz/secator/issues/1209)) ([0d7bf7d](https://github.com/freelabz/secator/commit/0d7bf7d6fe2c418f244049f87bb98cb537230c04))


### Bug Fixes

* **cli:** missing "help" field in option raises ValueError ([#1230](https://github.com/freelabz/secator/issues/1230)) ([74a6b39](https://github.com/freelabz/secator/commit/74a6b39078e85530064489eb290e960492b92a18))
* **config:** SECATOR_ADDONS_* invalid key override breaks Secator totally ([#1205](https://github.com/freelabz/secator/issues/1205)) ([2164993](https://github.com/freelabz/secator/commit/2164993b37797f5b2bacd83e89a002e46e59883b))
* dynamic task import order causing SyntaxError with external tasks ([#1213](https://github.com/freelabz/secator/issues/1213)) ([0e2fcd6](https://github.com/freelabz/secator/commit/0e2fcd6408cb801452169971e31f04f843073895))
* **exporters:** add runner warnings to report ([#1228](https://github.com/freelabz/secator/issues/1228)) ([1734f6b](https://github.com/freelabz/secator/commit/1734f6b4d7a0dad4cb2950b9cc9952907dc23266))
* **output:** display full node id instead of task name ([#1227](https://github.com/freelabz/secator/issues/1227)) ([e26f394](https://github.com/freelabz/secator/commit/e26f3944197aa38c9077dfdffabbb0df5be4dfca))
* **output:** Vulnerability colors display by severity, show tags for Tag ([#1229](https://github.com/freelabz/secator/issues/1229)) ([6ad35e3](https://github.com/freelabz/secator/commit/6ad35e3d11ab8aafcda58596216dca7ea3cfc6c9))
* **runner:** remove __getstate__/__setstate__, load driver hooks at init ([#1267](https://github.com/freelabz/secator/issues/1267)) ([2c6d2e8](https://github.com/freelabz/secator/commit/2c6d2e8eba638d6cdf275e7bdb101dadfa21b7da))
* **tests:** coverage report NoSource failure on main ([#1270](https://github.com/freelabz/secator/issues/1270)) ([8b3a2a3](https://github.com/freelabz/secator/commit/8b3a2a3dc639291a68dbe1edaf0535480d5b01bf))


### Performance Improvements

* **output-types:** cache keys() + O(1) deduplicate membership check ([#1220](https://github.com/freelabz/secator/issues/1220)) ([7a956e9](https://github.com/freelabz/secator/commit/7a956e9215ffdfe69d3b8c628b46d3665f835587))

## [0.38.0](https://github.com/freelabz/secator/compare/v0.37.1...v0.38.0) (2026-06-19)


### Features

* **routing:** allow tasks.overrides.&lt;task&gt;.profile to re-route static-profile tasks ([#1200](https://github.com/freelabz/secator/issues/1200)) ([1d41063](https://github.com/freelabz/secator/commit/1d4106360b2b299514c5016d3af8e992af81b61b))


### Bug Fixes

* **jswhois:** add --force option, always ([#1195](https://github.com/freelabz/secator/issues/1195)) ([4e495a6](https://github.com/freelabz/secator/commit/4e495a69780b9b7a2ee06b194ec8f7b3df24aef5))
* **katana:** use extra_large profile for headless crawls ([#1198](https://github.com/freelabz/secator/issues/1198)) ([d92e80c](https://github.com/freelabz/secator/commit/d92e80cfc300902e0398971624a57987f4e37e0e))
* **nmap:** repair truncated XML on timeout + per-task max timeout ([#1196](https://github.com/freelabz/secator/issues/1196)) ([36b8719](https://github.com/freelabz/secator/commit/36b87195f526480afe87a376ab040546596a1e39))
* test pollution bug ([29ee62f](https://github.com/freelabz/secator/commit/29ee62fc7c990f3b930c0d7d4ec6d0846b81d5a2))

## [0.37.1](https://github.com/freelabz/secator/compare/v0.37.0...v0.37.1) (2026-06-18)


### Bug Fixes

* **ffuf:** guard against missing has_fuzz_keyword attribute ([#1193](https://github.com/freelabz/secator/issues/1193)) ([10809f8](https://github.com/freelabz/secator/commit/10809f806599da833b51dee166a28991d73987a1))

## [0.37.0](https://github.com/freelabz/secator/compare/v0.36.4...v0.37.0) (2026-06-17)


### Features

* make the api driver work end-to-end in the CLI (queries, workspaces, operators) ([#1181](https://github.com/freelabz/secator/issues/1181)) ([d075115](https://github.com/freelabz/secator/commit/d075115583454b114f9ada824ff15a84c199d8dc))


### Bug Fixes

* **tty:** rare issue with tty ([#1184](https://github.com/freelabz/secator/issues/1184)) ([4dd45e6](https://github.com/freelabz/secator/commit/4dd45e6472d8e7f9c478a0c3d7d467364fbcb87e))

## [0.36.4](https://github.com/freelabz/secator/compare/v0.36.3...v0.36.4) (2026-06-16)


### Bug Fixes

* **mongodb:** warn instead of crashing on DocumentTooLarge ([#1186](https://github.com/freelabz/secator/issues/1186)) ([cb6a899](https://github.com/freelabz/secator/commit/cb6a899793f7db49631898f8e9743871b8bc9fb2))
* **query:** bare `type.field` resolves to a boolean match (field == True) ([#1185](https://github.com/freelabz/secator/issues/1185)) ([b9106fb](https://github.com/freelabz/secator/commit/b9106fb9bb4f72c4aa3ac410125e2435876586ac))
* stop a workflow inheriting a sibling workflow's errors ([#1182](https://github.com/freelabz/secator/issues/1182)) ([5fd5a89](https://github.com/freelabz/secator/commit/5fd5a891d19bc822b3356ee2f55a46bd966ddc13))

## [0.36.3](https://github.com/freelabz/secator/compare/v0.36.2...v0.36.3) (2026-06-15)


### Bug Fixes

* restore on_end hooks for chunk-parent tasks on unpickle ([#1180](https://github.com/freelabz/secator/issues/1180)) ([5c92833](https://github.com/freelabz/secator/commit/5c928331a79a6014e572132bf6c1206bb28813e5))
* **wpscan:** add --no-update and --update flags ([#1177](https://github.com/freelabz/secator/issues/1177)) ([36a1966](https://github.com/freelabz/secator/commit/36a196671bafea8a711ee63b80f9ed2bb4f9b8ef))

## [0.36.2](https://github.com/freelabz/secator/compare/v0.36.1...v0.36.2) (2026-06-15)


### Bug Fixes

* **chain:** keep non-persisted outputs (Target/Info) through the Celery chain so subdomains feed host_recon with MongoDB ([#1174](https://github.com/freelabz/secator/issues/1174)) ([b6f0380](https://github.com/freelabz/secator/commit/b6f0380b2c8694255e07e82cd566d3b654a84c9f))

## [0.36.1](https://github.com/freelabz/secator/compare/v0.36.0...v0.36.1) (2026-06-15)


### Bug Fixes

* **driver:** order drivers by priority so mongodb prevails over api ([#1172](https://github.com/freelabz/secator/issues/1172)) ([edb0dcf](https://github.com/freelabz/secator/commit/edb0dcf346ebf14322243120b59742c66da0b7de))

## [0.36.0](https://github.com/freelabz/secator/compare/v0.35.0...v0.36.0) (2026-06-11)


### Features

* **driver:** proper support for all backends in CLI commands (`r list`, `r info`, `query`, ...) ([#1164](https://github.com/freelabz/secator/issues/1164)) ([782361d](https://github.com/freelabz/secator/commit/782361dbde17efc16140dbbedbcd094329d8c062))


### Bug Fixes

* **cli:** put loader success messages in debug instead of console.print ([#1169](https://github.com/freelabz/secator/issues/1169)) ([2061a29](https://github.com/freelabz/secator/commit/2061a294a3145e4d58883350f79d1e4c1371c540))
* **exporters:** add `jsonl` exporter, fix `json` and `csv` exports ([#1166](https://github.com/freelabz/secator/issues/1166)) ([d5e4d6e](https://github.com/freelabz/secator/commit/d5e4d6e8fefbcbd1443d5dc21b3dc17ebdda03f6))
* **nuclei:** uppercase CVE id ([#1168](https://github.com/freelabz/secator/issues/1168)) ([a04e152](https://github.com/freelabz/secator/commit/a04e152c4d8fec75410bdf803ddf39c07dfcdc4c))


### Documentation

* add workspaces to cheatsheet ([#1171](https://github.com/freelabz/secator/issues/1171)) ([183f671](https://github.com/freelabz/secator/commit/183f6718a0e986952d0777d07b1f4b238ac3f130))
* better README for queries ([#1170](https://github.com/freelabz/secator/issues/1170)) ([a72f3be](https://github.com/freelabz/secator/commit/a72f3bee912a7ee8ed9d711e7cbb247137923d9f))

## [0.35.0](https://github.com/freelabz/secator/compare/v0.34.0...v0.35.0) (2026-06-10)


### Features

* **cli:** dynamic install addons ([#1144](https://github.com/freelabz/secator/issues/1144)) ([5f0de13](https://github.com/freelabz/secator/commit/5f0de13d4f1ae8a1ea5c6bd62e42c0b050b91afc))
* **cli:** improve `r show --format` with \n, Markdown, and file templates ([#1065](https://github.com/freelabz/secator/issues/1065)) ([d80ccd5](https://github.com/freelabz/secator/commit/d80ccd5d48ccb765b81252db7525866e4aa03ff7))
* **cli:** improve report/workspace/profile commands and ai setup ([#1140](https://github.com/freelabz/secator/issues/1140)) ([eabdd5c](https://github.com/freelabz/secator/commit/eabdd5c92cbb51f767bef34574e7fa7db558d5a1))
* **cli:** saved queries and `secator query` command ([#1139](https://github.com/freelabz/secator/issues/1139)) ([047aa04](https://github.com/freelabz/secator/commit/047aa041a00c87300da712714b3035d0cbc3f163))
* **profile:** support workspace, drivers and exporters in profiles ([#1137](https://github.com/freelabz/secator/issues/1137)) ([df04797](https://github.com/freelabz/secator/commit/df047975571f5fe3f4733f1c5664dc9a3dd3354d))
* **query:** add --limit / -l option to secator r show ([#1151](https://github.com/freelabz/secator/issues/1151)) ([a0da3c6](https://github.com/freelabz/secator/commit/a0da3c624ddd63a8cd526bd4d1904dde1a00b5fd))
* **sqlite:** add SQLite query driver + backend (mongodb parity) ([#1163](https://github.com/freelabz/secator/issues/1163)) ([fe9680d](https://github.com/freelabz/secator/commit/fe9680df309f7b68111726ca312063eb6d2a43e2))
* **workspace:** add automatic workspace routing ([#1158](https://github.com/freelabz/secator/issues/1158)) ([307eeb3](https://github.com/freelabz/secator/commit/307eeb3e2c22b1633a5bf5ab2776a562ab21f0dd))
* **workspace:** default profile per workspace ([#1132](https://github.com/freelabz/secator/issues/1132)) ([b38e52d](https://github.com/freelabz/secator/commit/b38e52d9db42119ff9e72a77398496ef06e1af96))


### Bug Fixes

* **ai:** handle OutputType objects from query results ([#1152](https://github.com/freelabz/secator/issues/1152)) ([8a41028](https://github.com/freelabz/secator/commit/8a41028fcc58a14dc6b9a3c907e67d71494b77ac))
* **ai:** yield Error for connection failures and use config context_window fallback ([#1119](https://github.com/freelabz/secator/issues/1119)) ([5484d22](https://github.com/freelabz/secator/commit/5484d221621f6fb07384c2e16a60640910a90204))
* **cli:** add 'in' operator to query language ([#1037](https://github.com/freelabz/secator/issues/1037)) ([f3b752c](https://github.com/freelabz/secator/commit/f3b752c80eae0ee5eab4d762d1375f8962b22944))
* **cli:** remove piped output behavior from 'secator r list' ([#1149](https://github.com/freelabz/secator/issues/1149)) ([5e0dd75](https://github.com/freelabz/secator/commit/5e0dd75338eba692ff75478f8ef042b9c1d46922))
* **cli:** sanitize workspace name in report info path construction ([#1146](https://github.com/freelabz/secator/issues/1146)) ([866ea4d](https://github.com/freelabz/secator/commit/866ea4d75714b3b1694656b81e67fda53137190d))
* **cli:** show _path and task source in secator r info errors/warnings ([#1155](https://github.com/freelabz/secator/issues/1155)) ([0b4942d](https://github.com/freelabz/secator/commit/0b4942d982def3d4653ed516bb73f6461419b2ac))
* **config:** rename `workspace` config key to `workspaces` ([#1162](https://github.com/freelabz/secator/issues/1162)) ([55a650e](https://github.com/freelabz/secator/commit/55a650e15ce75a63810472e52ac3536553c22ae4))
* **query:** validate output type fields and warn on unknown fields ([#1159](https://github.com/freelabz/secator/issues/1159)) ([56388a2](https://github.com/freelabz/secator/commit/56388a2ac526f2eb140de4bd8581f9a0493a67eb))
* revert "fix(runner): show task source name even when output is piped" ([#1136](https://github.com/freelabz/secator/issues/1136)) ([63280eb](https://github.com/freelabz/secator/commit/63280ebc27e967214d3e9d303b8454ab615ef6b2))
* **sqlite:** remove `sqlite` addon as it's in std library ([7f249fe](https://github.com/freelabz/secator/commit/7f249fec5ce0b6579f2d990c3f6105ee601d645a))
* **test:** remove sqlite addon enabled check ([df93876](https://github.com/freelabz/secator/commit/df93876ab43372beadbd593314ff7cf7f5aebfbe))


### Documentation

* update CLAUDE.md ([#1142](https://github.com/freelabz/secator/issues/1142)) ([a368160](https://github.com/freelabz/secator/commit/a3681601ced37814a9cffffcb91e545e323f05b0))

## [0.34.0](https://github.com/freelabz/secator/compare/v0.33.0...v0.34.0) (2026-06-06)


### Features

* **config:** add strategy flag to Config.set for list/dict append and remove ([#1129](https://github.com/freelabz/secator/issues/1129)) ([366df28](https://github.com/freelabz/secator/commit/366df286b04d6f5730106c403d53694d29729827))
* dynamic driver and exporter loading ([#1116](https://github.com/freelabz/secator/issues/1116)) ([44ac519](https://github.com/freelabz/secator/commit/44ac519b3c59f6856e817675fbbc3b3b7ea92e87))
* **output_types:** add epss_score, impact, remediation to Vulnerability type ([#1115](https://github.com/freelabz/secator/issues/1115)) ([4237cdc](https://github.com/freelabz/secator/commit/4237cdcac69a4671762a883efe3c29df10187bb3))
* **runner:** support chunking for python runner ([#1113](https://github.com/freelabz/secator/issues/1113)) ([037df3e](https://github.com/freelabz/secator/commit/037df3ec7a95b0640a9e0893266abed349793ebb))


### Bug Fixes

* **cli:** driver order not respected in cli ([#1123](https://github.com/freelabz/secator/issues/1123)) ([f712990](https://github.com/freelabz/secator/commit/f712990df8bc3bdc5a86bf432dc3321e00c41322))
* dynamic driver hooks not working in worker mode ([#1126](https://github.com/freelabz/secator/issues/1126)) ([f1f0ca2](https://github.com/freelabz/secator/commit/f1f0ca2d66460d933a3af1de4133aff1075dd16a))
* **markdown:** left-aligned markdown headers ([#1068](https://github.com/freelabz/secator/issues/1068)) ([798de6e](https://github.com/freelabz/secator/commit/798de6e1d3c5604b0292044f124f4efaf5b1b965))
* **runner:** show task source name even when output is piped ([#1121](https://github.com/freelabz/secator/issues/1121)) ([876819a](https://github.com/freelabz/secator/commit/876819ad5ec4cd223a0913f458bf05ba65f4849a))

## [0.33.0](https://github.com/freelabz/secator/compare/v0.32.0...v0.33.0) (2026-06-02)


### Features

* **tasks:** add cvss_vec to vulnerabilities from search_vulns / nuclei ([#1103](https://github.com/freelabz/secator/issues/1103)) ([eceb563](https://github.com/freelabz/secator/commit/eceb56395e6576590592b7df9ff6328e6244d0ff))


### Bug Fixes

* **ai:** list all models in setup ([#1102](https://github.com/freelabz/secator/issues/1102)) ([b06d3c2](https://github.com/freelabz/secator/commit/b06d3c252c54518b047debb520ac33ecf75fa1a0))
* **cli:** add locale to report dates ([#1097](https://github.com/freelabz/secator/issues/1097)) ([e7952aa](https://github.com/freelabz/secator/commit/e7952aa76c6822ccd8caa25bb894274fdee647c7))
* **httpx:** bump httpx to v1.9.0 ([#1104](https://github.com/freelabz/secator/issues/1104)) ([2f1ccc8](https://github.com/freelabz/secator/commit/2f1ccc8942dc8d50e47611db0ccb151cca12ac78))
* **nuclei:** add -nh / -no-httpx option ([#1109](https://github.com/freelabz/secator/issues/1109)) ([c16aceb](https://github.com/freelabz/secator/commit/c16acebef8aa9f098a4635e864ac6ee025f6e860))
* **nuclei:** add missing options ([#1095](https://github.com/freelabz/secator/issues/1095)) ([c00d53f](https://github.com/freelabz/secator/commit/c00d53fb7b0274e0d54d276a2b5a7094821af045))
* **output_types:** update vuln to not compare cvss score + vector + epss ([#1107](https://github.com/freelabz/secator/issues/1107)) ([0fb0a4a](https://github.com/freelabz/secator/commit/0fb0a4ad419a43110833329a5cd8785372de211c))
* **query:** handle nested dict dotted notation in --format ([#1086](https://github.com/freelabz/secator/issues/1086)) ([#1101](https://github.com/freelabz/secator/issues/1101)) ([013692d](https://github.com/freelabz/secator/commit/013692d652ff8af27dbaf4a31e53885cad2b6e98))
* **query:** prevent exception when regex starts with '*' or is a number ([#1105](https://github.com/freelabz/secator/issues/1105)) ([7a576d3](https://github.com/freelabz/secator/commit/7a576d357583d644c9553e5c27257684e7e8ba37))
* **runner:** prevent scan stuck in PENDING state after async completion ([#1106](https://github.com/freelabz/secator/issues/1106)) ([07195c4](https://github.com/freelabz/secator/commit/07195c46869311dec91ba9315620e188a3d60031))
* **testssl:** turn errors into warnings to stop scans from failing ([#1098](https://github.com/freelabz/secator/issues/1098)) ([734d2fe](https://github.com/freelabz/secator/commit/734d2fe4cf300d343d36b4ae7013345e1956b83b))

## [0.32.0](https://github.com/freelabz/secator/compare/v0.31.2...v0.32.0) (2026-05-12)


### Features

* **command:** isolated run directory ([#1081](https://github.com/freelabz/secator/issues/1081)) ([3a87b09](https://github.com/freelabz/secator/commit/3a87b099ccf944b29c301f26b4aea59bf961c2ff))
* **nuclei:** add -sr, -srd, and -logs option ([40c77bd](https://github.com/freelabz/secator/commit/40c77bdde96f9bd4ea27968dab1a67f747f1996a))
* **tree:** prune condition-failing nodes from scan/workflow tree display ([#1077](https://github.com/freelabz/secator/issues/1077)) ([f76c343](https://github.com/freelabz/secator/commit/f76c3432516351378ccef44bf7ca10dc7d805033))


### Bug Fixes

* **nuclei:** add -sr, -srd, and -logs option ([33b7f74](https://github.com/freelabz/secator/commit/33b7f742522b4f646fd302c80637a2da0d135871))
* **nuclei:** add -sr, -srd, and -logs option ([e3ff041](https://github.com/freelabz/secator/commit/e3ff041130b4cdb2530e14aaf072f282b10bf4a7))
* **search_vulns:** cvss score not pulled properly ([#1082](https://github.com/freelabz/secator/issues/1082)) ([9d2ccf5](https://github.com/freelabz/secator/commit/9d2ccf5546dcb1909268d2a2b4249b0a607a28e1))
* **tests:** update getasn integration test inputs and expected outputs ([#1084](https://github.com/freelabz/secator/issues/1084)) ([df01409](https://github.com/freelabz/secator/commit/df01409ebeb8309d3101ddc085456f175106f496))
* typo in README ([#1079](https://github.com/freelabz/secator/issues/1079)) ([13353c1](https://github.com/freelabz/secator/commit/13353c198e63eee4baae7bf1315ac7ef771dd963))
* **worker:** prevent target duplication when running in worker mode ([#1085](https://github.com/freelabz/secator/issues/1085)) ([b30e213](https://github.com/freelabz/secator/commit/b30e21355a5e85590ed1049fa1692d4d0ee25e19))

## [0.31.2](https://github.com/freelabz/secator/compare/v0.31.1...v0.31.2) (2026-05-06)


### Bug Fixes

* **target-filtering:** secondary task should not take ancestor results as direct input ([#1075](https://github.com/freelabz/secator/issues/1075)) ([358338b](https://github.com/freelabz/secator/commit/358338b9088994eb235fd42a9250df87f9b820ab))

## [0.31.1](https://github.com/freelabz/secator/compare/v0.31.0...v0.31.1) (2026-05-04)


### Bug Fixes

* **cli:** display vulnerability counts in secator r list ([#1048](https://github.com/freelabz/secator/issues/1048)) ([38dc777](https://github.com/freelabz/secator/commit/38dc7774d7428f93581007af41f346304dab5067))
* **cli:** fix update and addon install in universal script / zsh envs ([#1058](https://github.com/freelabz/secator/issues/1058)) ([225b04e](https://github.com/freelabz/secator/commit/225b04ef81c856b449fa33cc70ca622c9ed1d43a))
* **domain:** correctly deserialize Domain output type in Scan/Workflow runners ([#1060](https://github.com/freelabz/secator/issues/1060)) ([7519a04](https://github.com/freelabz/secator/commit/7519a047d6ddf1b1f0a6fa601f3b52b7811cf9ba))
* **target-filtering:** fix issue [#1070](https://github.com/freelabz/secator/issues/1070) - workflow tasks after first receiving 0 inputs in scan context ([#1073](https://github.com/freelabz/secator/issues/1073)) ([22ef3b2](https://github.com/freelabz/secator/commit/22ef3b28fdac30f1584a1e8dc0df0e197d70e4fa))
* **templates:** support nested dot notation in field extractor ([#1063](https://github.com/freelabz/secator/issues/1063)) ([f38575a](https://github.com/freelabz/secator/commit/f38575abef35a7053e98e4097f4e355a8a24268b))
* **test:** remove urlfinder flaky test ([47d88b2](https://github.com/freelabz/secator/commit/47d88b271f6d410051d7edaa646a2a93cd6c3ae3))
* **workflows:** use scan reports dir for storing results ([#1064](https://github.com/freelabz/secator/issues/1064)) ([fc8b21e](https://github.com/freelabz/secator/commit/fc8b21e7aa47bce1dc96d49d8eccef5db094ea72))

## [0.31.0](https://github.com/freelabz/secator/compare/v0.30.1...v0.31.0) (2026-04-23)


### Features

* **cli:** add workspace rm/remove/delete and report delete/rm/remove commands ([#1038](https://github.com/freelabz/secator/issues/1038)) ([8be4d82](https://github.com/freelabz/secator/commit/8be4d82adb8588c34f41b45a9377596417fbf73d))
* **tasks:** improve AI context management, add guardrails, remote interactivity ([#949](https://github.com/freelabz/secator/issues/949)) ([6d5b21f](https://github.com/freelabz/secator/commit/6d5b21f9d241badc3d9020190bb5587fbb63925f))


### Bug Fixes

* **cli:** {}-style --format strings broken when type name collides with field ([#1020](https://github.com/freelabz/secator/issues/1020)) ([91888a6](https://github.com/freelabz/secator/commit/91888a6c1848d28dbb37c49eaeeace18eb00807e))
* **cli:** add Profiles column and multi-target display to report list ([#1036](https://github.com/freelabz/secator/issues/1036)) ([f4d3fd0](https://github.com/freelabz/secator/commit/f4d3fd0ef4399ed60b22cda02b8c2e4e9eae1e85))
* **cli:** display runner tree to client in remote worker mode ([#1028](https://github.com/freelabz/secator/issues/1028)) ([8a82fb9](https://github.com/freelabz/secator/commit/8a82fb9bba23e097d059a42d070b52400d8e08ca))
* **cli:** display vulnerability counts in secator r list ([#1040](https://github.com/freelabz/secator/issues/1040)) ([57d72fe](https://github.com/freelabz/secator/commit/57d72fe8805975b8485fd10a76c5d893ef9c3a02))
* **cli:** dot-path --format broken when field name collides with type name ([#1027](https://github.com/freelabz/secator/issues/1027)) ([885c561](https://github.com/freelabz/secator/commit/885c561497b411f09bd41bfe3c7692d43dda505c))
* **cli:** humanize dates in secator r list ([#1033](https://github.com/freelabz/secator/issues/1033)) ([075a6c5](https://github.com/freelabz/secator/commit/075a6c54d2f218d8cda8b79d20458b7b40e20655))
* **cli:** remove secator report export command ([#1043](https://github.com/freelabz/secator/issues/1043)) ([9bbdd68](https://github.com/freelabz/secator/commit/9bbdd68f1beabe6af373bcb58f6f97fa02574930))
* **cli:** stream cmd and description to client in remote worker mode ([#1041](https://github.com/freelabz/secator/issues/1041)) ([46cccca](https://github.com/freelabz/secator/commit/46cccca4e36c7cdae6e51f1a9bd72f5a319eef53))
* **mapcidr:** prevent unsupported delay flag from being passed ([#1050](https://github.com/freelabz/secator/issues/1050)) ([6fb85f4](https://github.com/freelabz/secator/commit/6fb85f4e40ff763cded91ec5b206c7b33ea357fe))
* **runner:** add fix for killing worker when CTRL + C on non-process grouped tasks ([#1053](https://github.com/freelabz/secator/issues/1053)) ([ec2d23f](https://github.com/freelabz/secator/commit/ec2d23fe7742d6fd4c190a8ebaa9a78e358d0ed1))

## [0.30.1](https://github.com/freelabz/secator/compare/v0.30.0...v0.30.1) (2026-04-21)


### Bug Fixes

* **exporters:** TXT exporter produces empty files in runner context ([#1016](https://github.com/freelabz/secator/issues/1016)) ([5d9fc45](https://github.com/freelabz/secator/commit/5d9fc453fba6a2aba99daea2d3b2103b0f8422c3))

## [0.30.0](https://github.com/freelabz/secator/compare/v0.29.0...v0.30.0) (2026-04-21)


### Features

* **config:** support setting task-specific config overrides ([#1011](https://github.com/freelabz/secator/issues/1011)) ([f009dd6](https://github.com/freelabz/secator/commit/f009dd6345d068e0dfcc73826e1605a107467c01))


### Bug Fixes

* **core:** autodetect_type should not check file path if target is too long ([#1013](https://github.com/freelabz/secator/issues/1013)) ([1ed61cd](https://github.com/freelabz/secator/commit/1ed61cd3ec2662e9818b293482c6b95b978dc4ff))
* **runner:** exact-match source check prevents prefix-collision task failures ([#1001](https://github.com/freelabz/secator/issues/1001)) ([cfea916](https://github.com/freelabz/secator/commit/cfea9163c040fe6eaf133771e6a3b99cc9689b93))

## [0.29.0](https://github.com/freelabz/secator/compare/v0.28.0...v0.29.0) (2026-04-21)


### Features

* **cli:** improve report list and add report info command ([#997](https://github.com/freelabz/secator/issues/997)) ([cead276](https://github.com/freelabz/secator/commit/cead276e337b93b868e335c40b85315e5eed2b37))
* **nuclei:** add -severity option ([#1009](https://github.com/freelabz/secator/issues/1009)) ([cf5453c](https://github.com/freelabz/secator/commit/cf5453c3c22191a0d3bad86af349fe2dd781e0a2))


### Bug Fixes

* **exporters:** stream items in TxtExporter, cast dicts to OutputType ([#994](https://github.com/freelabz/secator/issues/994)) ([b178c17](https://github.com/freelabz/secator/commit/b178c175267bf6b920356c42a6598b6799941baa))
* **exporters:** Table exporter broken because of dict change ([#1005](https://github.com/freelabz/secator/issues/1005)) ([611ab84](https://github.com/freelabz/secator/commit/611ab840f93b2e135c3f2a5de088921190fd6451))
* **query:** add --format to report show and improve query expression support ([#1006](https://github.com/freelabz/secator/issues/1006)) ([50748d2](https://github.com/freelabz/secator/commit/50748d233819eac5b0d66dc8947a2bd77896be51))
* **query:** handle ~= regex operator in python_expr_to_mongo ([#989](https://github.com/freelabz/secator/issues/989)) ([70f4837](https://github.com/freelabz/secator/commit/70f4837d6051a2ce1bfe8e77c16a4b341b7a94bf))
* **vulnerability:** compare id.lower() with name.lower() to avoid repetition ([#996](https://github.com/freelabz/secator/issues/996)) ([68ef960](https://github.com/freelabz/secator/commit/68ef9608a1c5eea7e38fbce097e4c6c19d5514f0))
* **worker:** replace deprecated eventlet with gevent ([#1002](https://github.com/freelabz/secator/issues/1002)) ([e1e6662](https://github.com/freelabz/secator/commit/e1e666272f8086f3ed77ba5ba1fcb2558c6331f9))

## [0.28.0](https://github.com/freelabz/secator/compare/v0.27.0...v0.28.0) (2026-04-20)


### Features

* **core:** add group_by and improve search_vulns grouping ([#983](https://github.com/freelabz/secator/issues/983)) ([502b17c](https://github.com/freelabz/secator/commit/502b17c7581549400075d8b7fd56c6a53e27a192))
* **core:** chunk progress stream ([eecf3d8](https://github.com/freelabz/secator/commit/eecf3d85e55ca44df606b5fa10faab5e0e044568))
* **core:** unify query backends ([#981](https://github.com/freelabz/secator/issues/981)) ([96bbe43](https://github.com/freelabz/secator/commit/96bbe43e85b65e6181e58a453846c17a9210b4a9))


### Bug Fixes

* add SKIPPED state color ([#979](https://github.com/freelabz/secator/issues/979)) ([5fd45b5](https://github.com/freelabz/secator/commit/5fd45b50fdd62e6a32011609cc0dccc2a4907260))
* **command:** replace errors when invalid continuation bytes ([06acf63](https://github.com/freelabz/secator/commit/06acf63d6dc2cc62556de6acc60fe9f2f48ebb14))
* mongodb _id making exporters fail ([#985](https://github.com/freelabz/secator/issues/985)) ([f8cea60](https://github.com/freelabz/secator/commit/f8cea6000bfe030638c7bf090189459ea3b4e50a))

## [0.27.0](https://github.com/freelabz/secator/compare/v0.26.1...v0.27.0) (2026-04-13)


### Features

* **core:** support yield for on_line hook ([#970](https://github.com/freelabz/secator/issues/970)) ([632001c](https://github.com/freelabz/secator/commit/632001c6d33e32c5e65dda2fc0fde82fcded557f))
* **output_types:** add Technology output type ([#967](https://github.com/freelabz/secator/issues/967)) ([3ac8eb1](https://github.com/freelabz/secator/commit/3ac8eb1cd2d6a68ee4f40c553dc4306c774981dd))


### Bug Fixes

* **cli:** deduplicate short CLI parameters to prevent Click UserWarnings ([#972](https://github.com/freelabz/secator/issues/972)) ([075e0f1](https://github.com/freelabz/secator/commit/075e0f16a559dd8bae91b2ef72d6fd5f5b055fb0))
* **core:** add adp to circl provider + string to nmap input types ([755ded4](https://github.com/freelabz/secator/commit/755ded46bd5bba066bbf536072f77547a89ab984))
* divide rate_limit by chunk count when tasks are chunked ([#759](https://github.com/freelabz/secator/issues/759)) ([6510ab5](https://github.com/freelabz/secator/commit/6510ab50cf9bcc20c3baeaa744bdd342eacb9031))
* **nmap:** higher mass scan number (20) ([78c212d](https://github.com/freelabz/secator/commit/78c212d9e07614b0cb4f382aa0b9ee1c01f2908a))
* **query:** support dot notation for nested dict fields in query conditions ([#965](https://github.com/freelabz/secator/issues/965)) ([3dfa81b](https://github.com/freelabz/secator/commit/3dfa81b1cac0afb34364f8dc6e8fac9784945341))
* **test:** urlfinder integration test ([#975](https://github.com/freelabz/secator/issues/975)) ([8afd51e](https://github.com/freelabz/secator/commit/8afd51ee8da2d1e7966df6a3687cb4430a00bc1a))
* **workflow:** gracefully skip invalid tasks in workflows instead of crashing ([#974](https://github.com/freelabz/secator/issues/974)) ([a332f4a](https://github.com/freelabz/secator/commit/a332f4ad43c00b2976af3b6457f75e02ebf07ab6))

## [0.26.1](https://github.com/freelabz/secator/compare/v0.26.0...v0.26.1) (2026-04-02)


### Bug Fixes

* ai output type compat ([#960](https://github.com/freelabz/secator/issues/960)) ([93e6072](https://github.com/freelabz/secator/commit/93e6072be942dfb62e4840b534736a354e14a5c0))

## [0.26.0](https://github.com/freelabz/secator/compare/v0.25.7...v0.26.0) (2026-04-02)


### Features

* **ci:** add Claude Code GitHub Workflow ([#942](https://github.com/freelabz/secator/issues/942)) ([74df8a9](https://github.com/freelabz/secator/commit/74df8a9cb104e5fcc3d4fb84a0d51b12ba7223c7))
* **config:** add timeout parameter to ApiAddon and update API request handling ([#939](https://github.com/freelabz/secator/issues/939)) ([8ca7aea](https://github.com/freelabz/secator/commit/8ca7aea6a46fbaeed556a991fe6ef97a1776ee45))
* **hooks:** add Discord driver ([#946](https://github.com/freelabz/secator/issues/946)) ([522389b](https://github.com/freelabz/secator/commit/522389b3d9a8246fb8643c0b534ba1a4f2169f98))
* **query:** add ~= regex match operator to -q expressions ([#952](https://github.com/freelabz/secator/issues/952)) ([f68e185](https://github.com/freelabz/secator/commit/f68e185541d99a92845582b69e4548a81ba6494d))
* **tasks:** add `ai` task for ai-augmented pentests ([#940](https://github.com/freelabz/secator/issues/940)) ([7949cdf](https://github.com/freelabz/secator/commit/7949cdf9078018acf1d46a5f85e29d731259ae98))
* **tasks:** add support for ph + misc changes ([#202](https://github.com/freelabz/secator/issues/202)) ([7ffd31d](https://github.com/freelabz/secator/commit/7ffd31db337af9c303e27e3bd62b3dbd50d60882))
* **tasks:** update wpprobe parser for theme detection support ([#947](https://github.com/freelabz/secator/issues/947)) ([2b15177](https://github.com/freelabz/secator/commit/2b151779b02b2ccd2ddabc727a73385900cd87be))


### Bug Fixes

* improve perf by 30% with native __rich__ called instead of rich_to_ansi ([#944](https://github.com/freelabz/secator/issues/944)) ([1985a67](https://github.com/freelabz/secator/commit/1985a67c40a6c3f5b28218b11fe19da9d3baab65))
* **install:** migrate getasn, jswhois, whois, x8 to freelabz forks ([#941](https://github.com/freelabz/secator/issues/941)) ([6fe4cc1](https://github.com/freelabz/secator/commit/6fe4cc1aee19451f9687ebe611f7527e10883301))
* nmap dns + ids / headless tags + confidence tracking + workspace folder name fix ([#936](https://github.com/freelabz/secator/issues/936)) ([2a34a9a](https://github.com/freelabz/secator/commit/2a34a9a3bc2a50d8314ba6ebe22b482a7d9ee4ff))
* **tasks:** add `nmap` ping scan `-sL` + `nuclei` template condition `-tc` ([#950](https://github.com/freelabz/secator/issues/950)) ([e859555](https://github.com/freelabz/secator/commit/e859555b2e62925303504bcdc71f74a2800c8494))
* **test:** resolve failing urlfinder integration test ([#958](https://github.com/freelabz/secator/issues/958)) ([509da91](https://github.com/freelabz/secator/commit/509da9157ff0819692f3603d4dc9ce062c1af327))

## [0.25.7](https://github.com/freelabz/secator/compare/v0.25.6...v0.25.7) (2026-02-08)


### Bug Fixes

* improve tags for config + output types ([#933](https://github.com/freelabz/secator/issues/933)) ([f4f9e21](https://github.com/freelabz/secator/commit/f4f9e21926e6256ef2e95434ede01dd1bd668b95))

## [0.25.6](https://github.com/freelabz/secator/compare/v0.25.5...v0.25.6) (2026-02-05)


### Bug Fixes

* **search_vulns:** switch to profile "medium" ([#931](https://github.com/freelabz/secator/issues/931)) ([2d1a0ef](https://github.com/freelabz/secator/commit/2d1a0ef83a60837a10c7c4179228826df34722a7))

## [0.25.5](https://github.com/freelabz/secator/compare/v0.25.4...v0.25.5) (2026-02-03)


### Bug Fixes

* **ffuf:** remove on_item as it has errors and not needed ([#929](https://github.com/freelabz/secator/issues/929)) ([cfd1da0](https://github.com/freelabz/secator/commit/cfd1da06ba1565f2aa9eebc28b75d956c2042f65))

## [0.25.4](https://github.com/freelabz/secator/compare/v0.25.3...v0.25.4) (2026-02-01)


### Bug Fixes

* **command:** do not lstrip output, only rstrip ([#925](https://github.com/freelabz/secator/issues/925)) ([8d28557](https://github.com/freelabz/secator/commit/8d28557ec15710b2819d936ceb7351e6650082fc))
* **configs:** improve domain scan, domain_recon and url_dirsearch ([#927](https://github.com/freelabz/secator/issues/927)) ([16be6c0](https://github.com/freelabz/secator/commit/16be6c0b491bfe2513165fc4ad441ed78eafc378))
* **xurlfind3r:** serialization issue with Celery ([#926](https://github.com/freelabz/secator/issues/926)) ([b2e429f](https://github.com/freelabz/secator/commit/b2e429f2341fe2ff227c7d3f9ff78bcb31385fa5))

## [0.25.3](https://github.com/freelabz/secator/compare/v0.25.2...v0.25.3) (2026-01-29)


### Bug Fixes

* **core:** syntax error on python3.11 and above ([#921](https://github.com/freelabz/secator/issues/921)) ([29c6710](https://github.com/freelabz/secator/commit/29c671038b66e8f2bf662aa8b7c8d89d9241b5b5))
* **mongodb:** type filters ([#920](https://github.com/freelabz/secator/issues/920)) ([d8c8dfc](https://github.com/freelabz/secator/commit/d8c8dfc35213f76cfcb76aab20d718862dc8c6ac))

## [0.25.2](https://github.com/freelabz/secator/compare/v0.25.1...v0.25.2) (2026-01-27)


### Bug Fixes

* **cli:** worker reload in dev mode ([#917](https://github.com/freelabz/secator/issues/917)) ([6ba7948](https://github.com/freelabz/secator/commit/6ba7948fb1227594c976c0013fa0532c2b54f869))
* **mongodb:** max items default to -1 ([#918](https://github.com/freelabz/secator/issues/918)) ([7a64cba](https://github.com/freelabz/secator/commit/7a64cba348c78b03d6e925a8d5bbda5d583d7337))

## [0.25.1](https://github.com/freelabz/secator/compare/v0.25.0...v0.25.1) (2026-01-27)


### Bug Fixes

* **cli:** worker reload mode ([#916](https://github.com/freelabz/secator/issues/916)) ([ed599f8](https://github.com/freelabz/secator/commit/ed599f8242abeafd0e634a95f6b6f0df23f74982))
* datetimes in utc format ([#911](https://github.com/freelabz/secator/issues/911)) ([257141d](https://github.com/freelabz/secator/commit/257141d9869aa718805c2e657339a0bf810c7973))
* **mongodb:** timezone-aware retrieval of objects ([a2ab6ea](https://github.com/freelabz/secator/commit/a2ab6eac6ce1aaa2d85bf27bf8f1068b80843c3b))
* **output_types:** add `Domain` expiry warning and better date formatting ([#913](https://github.com/freelabz/secator/issues/913)) ([37669cb](https://github.com/freelabz/secator/commit/37669cb46b0147af1ece3e5aec12c5ca58f7375d))
* **tasks:** bug with no inputs ([b3a9672](https://github.com/freelabz/secator/commit/b3a9672e3b4bdde29e0efa0a22db3efe8b492a1a))
* **tasks:** extend input types support for multiple tasks ([#909](https://github.com/freelabz/secator/issues/909)) ([b47a0a6](https://github.com/freelabz/secator/commit/b47a0a69d27b657b8790a0c8de1d106fe39b5e41))
* trufflehog profile set to medium ([#910](https://github.com/freelabz/secator/issues/910)) ([82316ab](https://github.com/freelabz/secator/commit/82316abb41c78240f456659f5e448de1424130c0))

## [0.25.0](https://github.com/freelabz/secator/compare/v0.24.0...v0.25.0) (2026-01-21)


### Features

* **hook:** add API addon for external application integration ([#889](https://github.com/freelabz/secator/issues/889)) ([11fdde2](https://github.com/freelabz/secator/commit/11fdde2e124014793e772859473270ebb23cf96e))
* **installer:** add bash install script ([#902](https://github.com/freelabz/secator/issues/902)) ([c753662](https://github.com/freelabz/secator/commit/c7536620ef3b65d1d40ebb92d2b94463b8595921))
* **runner:** disable input chunking when input_chunk_size=-1 ([#895](https://github.com/freelabz/secator/issues/895)) ([b45ac15](https://github.com/freelabz/secator/commit/b45ac15954fc760e1517acbcf030871cec0b2aca))
* **runner:** migrate queue profiles from io/cpu to size-based system ([#894](https://github.com/freelabz/secator/issues/894)) ([010a5b9](https://github.com/freelabz/secator/commit/010a5b9e92abc92f6159ad7b013b782b661d813a))
* **runner:** support TemplateLoader instances in profiles parameter ([#899](https://github.com/freelabz/secator/issues/899)) ([affb762](https://github.com/freelabz/secator/commit/affb762dabaf589806691a8aa895ab449f71d0d3))
* **workflows:** add whoisdomain to domain_recon workflow ([#903](https://github.com/freelabz/secator/issues/903)) ([f466025](https://github.com/freelabz/secator/commit/f4660254b37f230feede1ed300a8955c3ec7d873))


### Bug Fixes

* certificates, testssl bug, subdomains discovery, replay proxy ([#871](https://github.com/freelabz/secator/issues/871)) ([1c9c3c6](https://github.com/freelabz/secator/commit/1c9c3c6f1bd0e30c30368f04b994421127f0385a))
* **cli:** worker reload in dev mode ([#908](https://github.com/freelabz/secator/issues/908)) ([374137d](https://github.com/freelabz/secator/commit/374137da8dc532460091d8047a92a438469f28fe))
* **command:** sudo prompt issue ([#901](https://github.com/freelabz/secator/issues/901)) ([b2fe076](https://github.com/freelabz/secator/commit/b2fe076ab2bdb68bcc4dc6ef1da97d8bda312a84))
* consolidate driver and exporter lists to single source of truth ([#845](https://github.com/freelabz/secator/issues/845)) ([c7c7d99](https://github.com/freelabz/secator/commit/c7c7d999828a390ae25859dbbab2923278be0045))
* **core:** delay and async runs ([#905](https://github.com/freelabz/secator/issues/905)) ([4899081](https://github.com/freelabz/secator/commit/4899081ddc57199ea72ee641ce1959fe4050df09))
* **docs:** improve scripts for generating images and cli record command ([#885](https://github.com/freelabz/secator/issues/885)) ([c709a62](https://github.com/freelabz/secator/commit/c709a620d56a35fa80ba1edc50e27f4b976555b4))
* **docs:** update README.md ([4349545](https://github.com/freelabz/secator/commit/4349545385fdbabe1461d4d96e129d50991e48ff))
* **gif:** add gif editing commands ([#887](https://github.com/freelabz/secator/issues/887)) ([92bdab8](https://github.com/freelabz/secator/commit/92bdab8737c9163cb6164d38a46fb07de63d9319))
* **install:** create parents dirs ([5c2d077](https://github.com/freelabz/secator/commit/5c2d077d87b691c342e37b43bcc87b3efc52fcd7))
* **installer:** move binary name to avoid conflicts ([#888](https://github.com/freelabz/secator/issues/888)) ([320b8f7](https://github.com/freelabz/secator/commit/320b8f7ffcd27d1c7dc0e76dfce22879fddaadc4))
* **lint:** lint fix ([e00efbe](https://github.com/freelabz/secator/commit/e00efbe7ea2b69117edaba6d1a62c5ecdb120cd5))
* **misc:** tag duplicates log_hook, install source issue, debug issue, dnsx disable input_chunk_size ([#900](https://github.com/freelabz/secator/issues/900)) ([beee270](https://github.com/freelabz/secator/commit/beee2703ea36b87acca5aae7b6a8c38ce2b04774))
* **mongodb:** add log hook for mongodb tag_duplicates ([#897](https://github.com/freelabz/secator/issues/897)) ([c96a2b3](https://github.com/freelabz/secator/commit/c96a2b3d2fe2897b3e6bce87ce792da128377fc8))
* **mongodb:** add max_items to mongodb addon ([#884](https://github.com/freelabz/secator/issues/884)) ([4d67b88](https://github.com/freelabz/secator/commit/4d67b8889979a392d588fff31a4209f57678b3ce))
* tag duplicates improv ([#864](https://github.com/freelabz/secator/issues/864)) ([88a73d7](https://github.com/freelabz/secator/commit/88a73d7f5ad1bbdfd082c9aa1b5643883747b373))
* **tasks:** katana invalid doc + xurlfind3r opt char ([#891](https://github.com/freelabz/secator/issues/891)) ([5f20b20](https://github.com/freelabz/secator/commit/5f20b20b6a3494a9689ab7fbc37db4f07f398c94))
* **tasks:** remove dirsearch support temporarily ([#882](https://github.com/freelabz/secator/issues/882)) ([da8dadc](https://github.com/freelabz/secator/commit/da8dadcc49114b75df15de4815390ed8bbfcfb33))
* **tasks:** remove x8 since build is broken ([#886](https://github.com/freelabz/secator/issues/886)) ([ef52135](https://github.com/freelabz/secator/commit/ef521354afb15b7836d39386baead55ddd23bf8c))
* **tasks:** testssl warning when cannot connect ([#904](https://github.com/freelabz/secator/issues/904)) ([3eea8bd](https://github.com/freelabz/secator/commit/3eea8bd23e8d70c5019878543c8000505e6ad4ba))
* **workflows:** only fuzz root urls in url_scan ([#896](https://github.com/freelabz/secator/issues/896)) ([4bca7ab](https://github.com/freelabz/secator/commit/4bca7ab9920fd57bf38aaa1d0fe9dde0dc2b384f))

## [0.24.0](https://github.com/freelabz/secator/compare/v0.23.0...v0.24.0) (2025-12-21)


### Features

* add --raw option to parse Burp-style HTTP requests for HTTP tasks ([#863](https://github.com/freelabz/secator/issues/863)) ([2b42496](https://github.com/freelabz/secator/commit/2b424962296f2a9f18443596805ac1b3116b19b0))
* **install:** support cachyos ([#866](https://github.com/freelabz/secator/issues/866)) ([88a7fbc](https://github.com/freelabz/secator/commit/88a7fbcdf774b28eaad6fffe9861e971199ddac4))


### Bug Fixes

* add PATH warnings for go, cargo, and pip installations ([#857](https://github.com/freelabz/secator/issues/857)) ([e2e406b](https://github.com/freelabz/secator/commit/e2e406bfcb9db06adda35a4f2a6ed77163aa7643))
* bup webserver and nuclei tag values ([#849](https://github.com/freelabz/secator/issues/849)) ([ff49a52](https://github.com/freelabz/secator/commit/ff49a52aec361ea3c8c4288be3ce0f53fd899fe6))
* **scan:** domain scan should consider non-validated subdomains ([#868](https://github.com/freelabz/secator/issues/868)) ([467f8b3](https://github.com/freelabz/secator/commit/467f8b349a8d44ef97524195e7348edb05477fa6))
* **tasks:** arpscan re-install ([#855](https://github.com/freelabz/secator/issues/855)) ([bdab5de](https://github.com/freelabz/secator/commit/bdab5deb6de8fb894a95247a37a7a578690b5e4e))
* **tasks:** ffuf default wordlist in fuzzing mode ([#853](https://github.com/freelabz/secator/issues/853)) ([043134a](https://github.com/freelabz/secator/commit/043134a2f1f086bf72283d37d37fd6a9f3447074))
* **tasks:** resolve cariddi UnboundLocalError when processing errors/secrets without params ([#851](https://github.com/freelabz/secator/issues/851)) ([a921be1](https://github.com/freelabz/secator/commit/a921be180583522f1c25e106afa43c09c3dde742))
* **tasks:** set prompt default auto-accept ([#854](https://github.com/freelabz/secator/issues/854)) ([6fbce41](https://github.com/freelabz/secator/commit/6fbce41b6cad77239b4a3ac4d23864e9796c34d1))
* **template:** workflow opts not serialized to dict ([#867](https://github.com/freelabz/secator/issues/867)) ([d0a4a19](https://github.com/freelabz/secator/commit/d0a4a19b66af59ae5165ff08d081fed7f31873e9))

## [0.23.0](https://github.com/freelabz/secator/compare/v0.22.2...v0.23.0) (2025-12-13)


### Features

* add shell completion for tasks, workflows, scans, and CLI options ([#839](https://github.com/freelabz/secator/issues/839)) ([93deb0c](https://github.com/freelabz/secator/commit/93deb0c0e5174c7ab747db8278b93ea7e03229a0))
* **tasks:** add netdetect, prompt, urlparser; workflows improvs ([#835](https://github.com/freelabz/secator/issues/835)) ([a4f1219](https://github.com/freelabz/secator/commit/a4f121904989a048b17db4d6bb3538852d83e949))


### Bug Fixes

* add retries for requests ([#836](https://github.com/freelabz/secator/issues/836)) ([e5d2a1f](https://github.com/freelabz/secator/commit/e5d2a1fef03062f3fc3180ccf7459aa567001fa2))
* **cli:** healthcheck for python-based tools ([6acdca9](https://github.com/freelabz/secator/commit/6acdca9c08a7f1480f597c6654bcb0f9a09abc14))
* **runner:** extract errors from last output lines using regex ([#838](https://github.com/freelabz/secator/issues/838)) ([448a07b](https://github.com/freelabz/secator/commit/448a07b963f3b7cb930e12f2869a9cbf39be1334))
* **tasks:** add default timeout to prompt ([#840](https://github.com/freelabz/secator/issues/840)) ([05c127b](https://github.com/freelabz/secator/commit/05c127bbf51c9c4dd2bee5e71070bedc1c380aad))
* **tasks:** add port to cidr_recon search_vulns target ([#841](https://github.com/freelabz/secator/issues/841)) ([78c9676](https://github.com/freelabz/secator/commit/78c9676c575189ed47b5129e98d630b1d1ca84a0))

## [0.22.2](https://github.com/freelabz/secator/compare/v0.22.1...v0.22.2) (2025-12-10)


### Bug Fixes

* **docs:** add missing tools to README.md tools table ([#831](https://github.com/freelabz/secator/issues/831)) ([16f444a](https://github.com/freelabz/secator/commit/16f444a7e17dc18691f47ced482c6c0ef630c979))
* simpler README.md ([290d899](https://github.com/freelabz/secator/commit/290d899d3e7b4e3151954dafafe991549da7a36d))
* **tasks:** restore nmap and naabu meta options ([#828](https://github.com/freelabz/secator/issues/828)) ([6bdaf2e](https://github.com/freelabz/secator/commit/6bdaf2e3594ac6049c742cb96b297cff5b105f71))

## [0.22.1](https://github.com/freelabz/secator/compare/v0.22.0...v0.22.1) (2025-12-09)


### Bug Fixes

* **cli:** broken secator pipes ([#826](https://github.com/freelabz/secator/issues/826)) ([518b50e](https://github.com/freelabz/secator/commit/518b50eaf823f42854bc0707efce5eb1e04441c2))
* misc bugfixes found in latest release ([#823](https://github.com/freelabz/secator/issues/823)) ([b458980](https://github.com/freelabz/secator/commit/b458980d47964577e69e6af5cbe7d9023b255b5e))
* **tests:** remove failing test on ci ([742233b](https://github.com/freelabz/secator/commit/742233ba84e77f4667a6cabdba0c51cd7d850b64))

## [0.22.0](https://github.com/freelabz/secator/compare/v0.21.1...v0.22.0) (2025-12-08)


### Features

* add `secator cheatsheet` command ([#799](https://github.com/freelabz/secator/issues/799)) ([f39e082](https://github.com/freelabz/secator/commit/f39e08259f6d97ada57faad9da36c4eaf3df8eee))
* add PythonRunner base class for Python-based tasks ([#775](https://github.com/freelabz/secator/issues/775)) ([d88b3c5](https://github.com/freelabz/secator/commit/d88b3c57f19c4d34aeb756f0b9d93cbb04124e67))
* **docs:** add long_description field to workflow and scan templates ([#810](https://github.com/freelabz/secator/issues/810)) ([9190467](https://github.com/freelabz/secator/commit/9190467b09f046e0d3d35eef4a385c16f5398f57))
* **runner:** add default_inputs support for workflows ([#762](https://github.com/freelabz/secator/issues/762)) ([36805d2](https://github.com/freelabz/secator/commit/36805d242eee605c4a738195fbe1c40178b4edee))
* **tasks/workflows:** add arpscan integration and improve cidr_recon ([#815](https://github.com/freelabz/secator/issues/815)) ([ce42773](https://github.com/freelabz/secator/commit/ce42773ff2fb3e3f1eef4a08a1734258c4016bc6))
* **tasks:** add search_vulns integration ([#787](https://github.com/freelabz/secator/issues/787)) ([d46e724](https://github.com/freelabz/secator/commit/d46e7247c98b330af728bc6e19e922c8f2fb7f7e))
* **tasks:** add ssh-audit task integration ([#780](https://github.com/freelabz/secator/issues/780)) ([b34de13](https://github.com/freelabz/secator/commit/b34de134c065c3aef7dfbfd768109dc8cd6f65fc))


### Bug Fixes

* **configs:** improve output_types, scans filters and add active flag ([#817](https://github.com/freelabz/secator/issues/817)) ([d7956b3](https://github.com/freelabz/secator/commit/d7956b3db566470c75731fee7ffd55dbadb0abf0))
* **core:** broken piped inputs and cidr_recon workflow improvements ([#821](https://github.com/freelabz/secator/issues/821)) ([4f95c52](https://github.com/freelabz/secator/commit/4f95c520069b7e8f9f0c4d2810f9eda87fc2c924))
* ffuf verified subdomain status and subdomain recon updates ([#808](https://github.com/freelabz/secator/issues/808)) ([d67d8f4](https://github.com/freelabz/secator/commit/d67d8f45d2452aa527d1e9cb5dc1db593f159cb3))
* **install:** exact version of gitleaks when installing from source ([#800](https://github.com/freelabz/secator/issues/800)) ([8f2fe62](https://github.com/freelabz/secator/commit/8f2fe621e5ba463604fcb88570a565d439b47492))
* **misc:** only show chunk info in celery worker process, hs opt ([#801](https://github.com/freelabz/secator/issues/801)) ([b35ad9d](https://github.com/freelabz/secator/commit/b35ad9d5d446613e972e890f67462465451bdd33))
* **runner:** handle boolean False in config option overrides ([#806](https://github.com/freelabz/secator/issues/806)) ([0ba7cd0](https://github.com/freelabz/secator/commit/0ba7cd0975a11dcb5fa68ebbeefc7f1b18804b81))
* **security:** prevent against command injections with shlex ([#816](https://github.com/freelabz/secator/issues/816)) ([37337eb](https://github.com/freelabz/secator/commit/37337eb02b5dd30435442d6a11383541c74d46ad))
* **tasks:** accept any input for search_vulns ([#804](https://github.com/freelabz/secator/issues/804)) ([ef65749](https://github.com/freelabz/secator/commit/ef657493a48c92a5544812a25673c216d9179a26))
* **tasks:** gau subs should output only subdomains, not urls ([#796](https://github.com/freelabz/secator/issues/796)) ([bce92bf](https://github.com/freelabz/secator/commit/bce92bf24386df0f1a2b5bc5e462ad2b0a97df33))
* **test:** dockerfile space issue on osx ([#807](https://github.com/freelabz/secator/issues/807)) ([b6f6424](https://github.com/freelabz/secator/commit/b6f642416f2dc7193a87c761ab836db599d052b8))

## [0.21.1](https://github.com/freelabz/secator/compare/v0.21.0...v0.21.1) (2025-11-26)


### Bug Fixes

* katana response and testssl install deps ([#794](https://github.com/freelabz/secator/issues/794)) ([9155d87](https://github.com/freelabz/secator/commit/9155d871ad1a86e3d24a36658b41112815c77cf6))

## [0.21.0](https://github.com/freelabz/secator/compare/v0.20.1...v0.21.0) (2025-11-25)


### Features

* improve tag output type, improve workflows ([#791](https://github.com/freelabz/secator/issues/791)) ([0b4ab64](https://github.com/freelabz/secator/commit/0b4ab6481ed492188034a67a290d22b3eee5d5d4))

## [0.20.1](https://github.com/freelabz/secator/compare/v0.20.0...v0.20.1) (2025-11-21)


### Bug Fixes

* tag output, add fixtures for all tasks, improve test coverage ([#755](https://github.com/freelabz/secator/issues/755)) ([cd4c52c](https://github.com/freelabz/secator/commit/cd4c52ccdce3ce5058ef7cd2b1ea64d2401bb9cb))

## [0.20.0](https://github.com/freelabz/secator/compare/v0.19.1...v0.20.0) (2025-11-20)


### Features

* add tag category field ([#741](https://github.com/freelabz/secator/issues/741)) ([92ec6b8](https://github.com/freelabz/secator/commit/92ec6b817b5921bde00c9bbbde6662273711efaf))
* **core:** add 'verified' field for Url / Subdomain, add passive option and profile ([#753](https://github.com/freelabz/secator/issues/753)) ([9685b40](https://github.com/freelabz/secator/commit/9685b401a23afafa09df959e00bb2b8948fc9c29))
* improve code_scan workflow, rework secret hunters, enhance tag formatting ([#750](https://github.com/freelabz/secator/issues/750)) ([e65c8a8](https://github.com/freelabz/secator/commit/e65c8a841b28fa9701685b41888e2e4c7d01e3f4))
* **task:** jswhois integration ([#742](https://github.com/freelabz/secator/issues/742)) ([fa699e8](https://github.com/freelabz/secator/commit/fa699e8f7336a3579ff8d2054ea50223a6cf0cc9))
* **tasks:** getasn integration ([#739](https://github.com/freelabz/secator/issues/739)) ([0bd2e61](https://github.com/freelabz/secator/commit/0bd2e61d841c5983c62cb64d13306a0cc4aa0284))
* **tasks:** trufflehog integration ([#749](https://github.com/freelabz/secator/issues/749)) ([40cce2a](https://github.com/freelabz/secator/commit/40cce2a21d2e795babc1bfe2b4552d3505b834ab))
* **tasks:** x8 integration and param fuzzers improvements ([#748](https://github.com/freelabz/secator/issues/748)) ([049c99a](https://github.com/freelabz/secator/commit/049c99ab9b24f06c9b5aec1f930df2d87eae5568))
* **task:** whois integration ([#672](https://github.com/freelabz/secator/issues/672)) ([f5e3110](https://github.com/freelabz/secator/commit/f5e311054d5c7be89c4bf706298db07face2a36e))
* **workflows:** add domain_recon workflow ([#743](https://github.com/freelabz/secator/issues/743)) ([4d052af](https://github.com/freelabz/secator/commit/4d052afc146a7ca77be56c3307ee6566269affe9))


### Bug Fixes

* **build:** add cargo install to list of supported builders ([#751](https://github.com/freelabz/secator/issues/751)) ([fa75727](https://github.com/freelabz/secator/commit/fa757278165c73dfb28eab97002e43fe1cff8c23))
* **dnsx:** basic dns query before bruteforce to check for false positives ([#744](https://github.com/freelabz/secator/issues/744)) ([eb45457](https://github.com/freelabz/secator/commit/eb4545734c5591154ce29253e9f5a906390369ed))
* **ffuf:** bruteforce output subdomains ([#746](https://github.com/freelabz/secator/issues/746)) ([29eb9fb](https://github.com/freelabz/secator/commit/29eb9fb2b519548989f35217f441494f55d367fc))
* **installer:** issues with repeated package install and version parsing ([#754](https://github.com/freelabz/secator/issues/754)) ([2e4d0c7](https://github.com/freelabz/secator/commit/2e4d0c77364efed85647ecab7083cb87d98e6738))
* remove github handles if no bin ([#752](https://github.com/freelabz/secator/issues/752)) ([896d399](https://github.com/freelabz/secator/commit/896d3995f22c2cd19b959041eba9a3f8b669e9dd))

## [0.19.1](https://github.com/freelabz/secator/compare/v0.19.0...v0.19.1) (2025-11-07)


### Bug Fixes

* **mongodb:** add flexible types to tag_duplicates ([#738](https://github.com/freelabz/secator/issues/738)) ([d9b0f5f](https://github.com/freelabz/secator/commit/d9b0f5f39fbd82ffcc211c7673fffa6ff9a1ec24))
* wpscan and wpprobe issues ([#735](https://github.com/freelabz/secator/issues/735)) ([a51e351](https://github.com/freelabz/secator/commit/a51e351935b2c4849d181a986b0d77c954b8be2b))

## [0.19.0](https://github.com/freelabz/secator/compare/v0.18.0...v0.19.0) (2025-10-23)


### Features

* add monitor thread ([#727](https://github.com/freelabz/secator/issues/727)) ([5377e77](https://github.com/freelabz/secator/commit/5377e77186c88b1331b7ddc4a5304a610ad3e253))

## [0.18.0](https://github.com/freelabz/secator/compare/v0.17.0...v0.18.0) (2025-10-22)


### Features

* **workflow:** update user hunt ([#688](https://github.com/freelabz/secator/issues/688)) ([e4f3e29](https://github.com/freelabz/secator/commit/e4f3e294c1668c66ed893305b0147df37cb4453a))


### Bug Fixes

* broken sudo prompt because of os.setsid ([#722](https://github.com/freelabz/secator/issues/722)) ([5c77957](https://github.com/freelabz/secator/commit/5c77957cb78533b7e819c01c19de6e46eae0d2af))
* bugs and warnings in task data ([#714](https://github.com/freelabz/secator/issues/714)) ([845415b](https://github.com/freelabz/secator/commit/845415bb337f77867d49be66bbd23eaf307e5848))
* bup file flag ([#725](https://github.com/freelabz/secator/issues/725)) ([0622ef5](https://github.com/freelabz/secator/commit/0622ef509b1dc33996dd5e89aea5cd802160744d))
* context propagation for subtasks ([#720](https://github.com/freelabz/secator/issues/720)) ([d636aa6](https://github.com/freelabz/secator/commit/d636aa66562fd030299fce20f3abaeca283eaf74))
* **fping:** remove bad options, add new ones ([#713](https://github.com/freelabz/secator/issues/713)) ([4356b4f](https://github.com/freelabz/secator/commit/4356b4f120043e2f94973a9c0061345a06efaeda))
* maigret version pin ([#721](https://github.com/freelabz/secator/issues/721)) ([488b5a1](https://github.com/freelabz/secator/commit/488b5a1b994e6d3dfadc409d09aaaeb93ff60fb4))
* subfinder integration tests ([#724](https://github.com/freelabz/secator/issues/724)) ([8163152](https://github.com/freelabz/secator/commit/8163152efb09f3854ec9fa7125b16084eda4c98f))
* wpscan errors and wordpress workflow ([#723](https://github.com/freelabz/secator/issues/723)) ([8ee32aa](https://github.com/freelabz/secator/commit/8ee32aacb1310cfb833bdcf696477ae29eb271c7))

## [0.17.0](https://github.com/freelabz/secator/compare/v0.16.5...v0.17.0) (2025-09-06)


### Features

* enforceable memory limits ([#710](https://github.com/freelabz/secator/issues/710)) ([eaefa1f](https://github.com/freelabz/secator/commit/eaefa1f5497af4d6a6020e09d5f954ae4639f20c))


### Bug Fixes

* prod optimizations ([#708](https://github.com/freelabz/secator/issues/708)) ([efb5d3c](https://github.com/freelabz/secator/commit/efb5d3ce637a5de6e23ed157fd85d2a39bef360d))

## [0.16.5](https://github.com/freelabz/secator/compare/v0.16.4...v0.16.5) (2025-06-25)


### Bug Fixes

* **celery:** pass mongodb uuids when enabled ([#701](https://github.com/freelabz/secator/issues/701)) ([64b43e8](https://github.com/freelabz/secator/commit/64b43e88659c963a0c526829a2f72ee75348edef))
* **ci:** add apt update in ci ([261d1e8](https://github.com/freelabz/secator/commit/261d1e8bdbca06e85adf3df7a9489bff7ba445ab))
* prod optimizations (GCS ValueError, dynamic profile for fuzzers with big wordlists) ([#707](https://github.com/freelabz/secator/issues/707)) ([bcd6024](https://github.com/freelabz/secator/commit/bcd6024d91362ca141b71a49c4f80c759e1801ca))

## [0.16.4](https://github.com/freelabz/secator/compare/v0.16.3...v0.16.4) (2025-06-13)


### Bug Fixes

* **dalfox:** reduce chunk size for dalfox ([#700](https://github.com/freelabz/secator/issues/700)) ([c14be68](https://github.com/freelabz/secator/commit/c14be68427d18072cf75c61fb6ae966f97515d15))
* **gcs:** add stored_response_path to sent items ([#697](https://github.com/freelabz/secator/issues/697)) ([7c6f992](https://github.com/freelabz/secator/commit/7c6f992b6c7898e956436e169b64af1d9f1d8934))
* mongodb optimizations ([#699](https://github.com/freelabz/secator/issues/699)) ([c0497a6](https://github.com/freelabz/secator/commit/c0497a67c293680dafdc052eff510ffd17edafe6))

## [0.16.3](https://github.com/freelabz/secator/compare/v0.16.2...v0.16.3) (2025-06-11)


### Bug Fixes

* bup file flag ([#690](https://github.com/freelabz/secator/issues/690)) ([83d83d7](https://github.com/freelabz/secator/commit/83d83d72c5c523ea44dcc3cb78f478c935ed4127))
* **celery:** add no_live_updates to skip backend updates ([#695](https://github.com/freelabz/secator/issues/695)) ([c99599c](https://github.com/freelabz/secator/commit/c99599caa219312e8ca2e190d8353960ca4f2633))
* **dalfox:** use jsonl option instead of json ([#692](https://github.com/freelabz/secator/issues/692)) ([c406e34](https://github.com/freelabz/secator/commit/c406e346a4011b0c57efd7b6d5e518ee6d7953e6))
* **mongodb:** add all output types ([#696](https://github.com/freelabz/secator/issues/696)) ([af98935](https://github.com/freelabz/secator/commit/af989352662f53903768c268347e6046db9dd8fd))
* show info message for mark_runner_started / mark_runner_completed ([#694](https://github.com/freelabz/secator/issues/694)) ([ed0f6cb](https://github.com/freelabz/secator/commit/ed0f6cb1464c962fc6f65381762fd23330f9aa85))
* **workflow:** put cariddi in crawlers group ([#693](https://github.com/freelabz/secator/issues/693)) ([a9e1afd](https://github.com/freelabz/secator/commit/a9e1afd97256aefc33d179d9e3d4091f24b332b2))

## [0.16.2](https://github.com/freelabz/secator/compare/v0.16.1...v0.16.2) (2025-06-06)


### Bug Fixes

* run hooks when no_poll is True ([#686](https://github.com/freelabz/secator/issues/686)) ([32e8dba](https://github.com/freelabz/secator/commit/32e8dba71f153a70583855b5401595cedd66b49c))

## [0.16.1](https://github.com/freelabz/secator/compare/v0.16.0...v0.16.1) (2025-06-05)


### Bug Fixes

* maigret output types ([#683](https://github.com/freelabz/secator/issues/683)) ([c3d9193](https://github.com/freelabz/secator/commit/c3d9193662a4272084fa636ad5ac815eddb6afc3))

## [0.16.0](https://github.com/freelabz/secator/compare/v0.15.1...v0.16.0) (2025-06-05)


### Features

* **`dnsx`:** merge `dnsxbrute` into `dnsx` ([#571](https://github.com/freelabz/secator/issues/571)) ([d30a497](https://github.com/freelabz/secator/commit/d30a4974cafba8c5a88afbe41b46f230e0667624))
* add task revoke state and perf improvements ([#678](https://github.com/freelabz/secator/issues/678)) ([2a3bf08](https://github.com/freelabz/secator/commit/2a3bf089a643f889417da447047a6d45818dbb24))
* allow returning errors in hooks ([#632](https://github.com/freelabz/secator/issues/632)) ([39a56bd](https://github.com/freelabz/secator/commit/39a56bdb3d7e3cc91db28f227ee3c8d517319ba2))
* improve bbot output types ([#627](https://github.com/freelabz/secator/issues/627)) ([3b0aa5d](https://github.com/freelabz/secator/commit/3b0aa5de419cdabb4e450373d98942b32f52565d))
* improve runner logic, workflow building, results filtering logic; and add config defaults for profiles & drivers ([#673](https://github.com/freelabz/secator/issues/673)) ([df94657](https://github.com/freelabz/secator/commit/df94657836baf380b0a00bb02467a04bbbb6ea39))
* improve template loading flow ([#667](https://github.com/freelabz/secator/issues/667)) ([f223120](https://github.com/freelabz/secator/commit/f2231200917a2eff1fb35f782739a4ae52b2382b))
* memory optimizations ([#681](https://github.com/freelabz/secator/issues/681)) ([d633133](https://github.com/freelabz/secator/commit/d633133263f0b1bcab54a2a0278b46fa37c5c5ab))
* **misc:** condition-based runs, chunked_by opts, dynamic task profiles, cli improvements ([#659](https://github.com/freelabz/secator/issues/659)) ([e8225cd](https://github.com/freelabz/secator/commit/e8225cd1b434569ecdb6b99f48821bc7c581896e))
* **runner:** add input validation to all tasks and workflows ([#663](https://github.com/freelabz/secator/issues/663)) ([8392551](https://github.com/freelabz/secator/commit/839255108d5a688cad96940bc44f86ff5ae66ba3))
* **runner:** improve option handling ([#670](https://github.com/freelabz/secator/issues/670)) ([59b1c68](https://github.com/freelabz/secator/commit/59b1c68abe90a738dff04ee7a1ef68078ff7fa21))
* **scans:** improve scans ([#660](https://github.com/freelabz/secator/issues/660)) ([bdd38ec](https://github.com/freelabz/secator/commit/bdd38ecbf1f1479dee5f1f39583047f8a6abccd8))
* use os system for CLI and better labs ([#649](https://github.com/freelabz/secator/issues/649)) ([8b49912](https://github.com/freelabz/secator/commit/8b499121e4c646943cb8d692e80e99c85b396d5a))
* **workflow:** improve subdomain_recon workflow ([#657](https://github.com/freelabz/secator/issues/657)) ([bc65092](https://github.com/freelabz/secator/commit/bc6509270031d422ceb0007be415d9cb8066534c))


### Bug Fixes

* allow dry-run mode to work without targets ([#624](https://github.com/freelabz/secator/issues/624)) ([cccffb9](https://github.com/freelabz/secator/commit/cccffb93ba4537887bed656319d47351ba5f8618))
* check task is registered before running test ([1f5cd83](https://github.com/freelabz/secator/commit/1f5cd831c81f8773d619c9f5b4e137f7247ce3e0))
* formatting for dynamic opts ([#628](https://github.com/freelabz/secator/issues/628)) ([dcbbfe9](https://github.com/freelabz/secator/commit/dcbbfe9d7f0acf95c8a5a0ccf787d5c9abcfbcef))
* header options conversion ([#633](https://github.com/freelabz/secator/issues/633)) ([6ae8423](https://github.com/freelabz/secator/commit/6ae8423a75e2cab31ebc90b6b0fdaba44eba430f))
* header parsing ([#629](https://github.com/freelabz/secator/issues/629)) ([db2f028](https://github.com/freelabz/secator/commit/db2f028a40fed0188855299f413b9e12f3dae8cf))
* improve mongodb duplicate checker ([#626](https://github.com/freelabz/secator/issues/626)) ([bf277a9](https://github.com/freelabz/secator/commit/bf277a9d91da263e9ef6fdcd6cb6f15499bfb79d))
* **installer:** compound distro.like() on distribs like popos ([#653](https://github.com/freelabz/secator/issues/653)) ([3687e1d](https://github.com/freelabz/secator/commit/3687e1d54ab5065286952b71c624b2eda276ed50))
* **installer:** ignore dev/post release from PyPI ([#634](https://github.com/freelabz/secator/issues/634)) ([614c3e2](https://github.com/freelabz/secator/commit/614c3e2c20566c7a608816ad504128a10b1923d1))
* **installer:** secator update with correct package version ([#648](https://github.com/freelabz/secator/issues/648)) ([a9cf189](https://github.com/freelabz/secator/commit/a9cf1899cade5d34f25c002eac9feeabbdc6353e))
* lab --wait not in gitlab runner ([070ae84](https://github.com/freelabz/secator/commit/070ae84d4be8b5cfa4e4336a0d089ab12629ba3c))
* logic to test all tasks ([3bd7503](https://github.com/freelabz/secator/commit/3bd7503c100aa4584bd3289a1bab013439e7810a))
* os.system return code ([02aed75](https://github.com/freelabz/secator/commit/02aed757a9a8764c22e28c133c19e5de66b188fb))
* progress type fields ([#652](https://github.com/freelabz/secator/issues/652)) ([f146914](https://github.com/freelabz/secator/commit/f146914f3d947a536ada03201e8f3fdf08615a54))
* remove duplicates from txt exporter ([#630](https://github.com/freelabz/secator/issues/630)) ([88ba5c5](https://github.com/freelabz/secator/commit/88ba5c5c339f91da32b72f17bed54a65988b2d8b))
* remove fping -r flag by default, show alive hosts better ([#665](https://github.com/freelabz/secator/issues/665)) ([5c945fd](https://github.com/freelabz/secator/commit/5c945fdcf1ad7422698fe5519bc5abddcc0473ca))
* remove no-recreate flag in labs as not supported by github runner ([bd997a8](https://github.com/freelabz/secator/commit/bd997a8f8c1607f49418db98ef733caefad6b0b7))
* short opt incorrectly named ([#631](https://github.com/freelabz/secator/issues/631)) ([0c73c60](https://github.com/freelabz/secator/commit/0c73c60380616dfab268d2541f83bf9cf4518098))
* tasks with no file flag need input_chunk_size=1 ([#668](https://github.com/freelabz/secator/issues/668)) ([a088c94](https://github.com/freelabz/secator/commit/a088c949219718757fd1611acf8ddb8167b0deb8))
* tools in readme, arjun chunk and ffuf header  ([#679](https://github.com/freelabz/secator/issues/679)) ([654ff30](https://github.com/freelabz/secator/commit/654ff30ca2ffc1caae7e797df922b86cd83a98ad))
* tools table generator update ([9420f14](https://github.com/freelabz/secator/commit/9420f1426d722079d9058c7b37e4118119dc9542))
* update ci workflow ([f4c2b13](https://github.com/freelabz/secator/commit/f4c2b1300fc7d4417704eee7e9917bf184039feb))
* update generate table workflow ([ff62702](https://github.com/freelabz/secator/commit/ff627029120a146e55e5dbc6b95d1d9adf9cb8fa))
* vulnerability output reference when unset ([#625](https://github.com/freelabz/secator/issues/625)) ([a656fbf](https://github.com/freelabz/secator/commit/a656fbfd306b334fdca72cdc04321cd2e8c749bb))


### Documentation

* generate tools table md ([#610](https://github.com/freelabz/secator/issues/610)) ([d60f11e](https://github.com/freelabz/secator/commit/d60f11ea72999b163e55634c8bdabaf134e3b368))

## [0.15.0](https://github.com/freelabz/secator/compare/v0.14.0...v0.15.0) (2025-05-04)


### Features

* improve cli usage and add multi input types ([#609](https://github.com/freelabz/secator/issues/609)) ([b850914](https://github.com/freelabz/secator/commit/b8509141e62dfd72e0b4f15c2b9b5466089e9818))


### Bug Fixes

* installer issue on non-standard distribs ([#613](https://github.com/freelabz/secator/issues/613)) ([194e911](https://github.com/freelabz/secator/commit/194e911b420fcbb0feec3b563a098a3f36cc09cd))

## [0.14.0](https://github.com/freelabz/secator/compare/v0.13.0...v0.14.0) (2025-04-30)


### Features

* add support for profiles ([#532](https://github.com/freelabz/secator/issues/532)) ([6f499b7](https://github.com/freelabz/secator/commit/6f499b72ec18dddde717e00318be4e2b53cc0478))


### Bug Fixes

* **cli:** restore --unified option, delete port_scan workflow ([#606](https://github.com/freelabz/secator/issues/606)) ([6dc647d](https://github.com/freelabz/secator/commit/6dc647d7205d15faa1c675485af441549d798118))

## [0.13.0](https://github.com/freelabz/secator/compare/v0.12.0...v0.13.0) (2025-04-29)


### Features

* **core:** restore default task opts, improve workflows ([#560](https://github.com/freelabz/secator/issues/560)) ([4849d44](https://github.com/freelabz/secator/commit/4849d44448f52529380a6d9163a1b4db54114958))


### Bug Fixes

* use distro.like() instead of distro.id() ([#604](https://github.com/freelabz/secator/issues/604)) ([15157d4](https://github.com/freelabz/secator/commit/15157d433a0c60292ed91bb26f513a10f15924c2))

## [0.12.0](https://github.com/freelabz/secator/compare/v0.11.1...v0.12.0) (2025-04-24)


### Features

* add --show option to display yaml ([#601](https://github.com/freelabz/secator/issues/601)) ([8edffe9](https://github.com/freelabz/secator/commit/8edffe9f879bb7a99a7e5fead1a18dbf6da5d140))
* **arjun:** add --disable-redirects opts ([#598](https://github.com/freelabz/secator/issues/598)) ([17618c7](https://github.com/freelabz/secator/commit/17618c7ca647536207a96ce2c235ec5227db2cef))
* **workflows:** improve url params fuzz workflow ([#597](https://github.com/freelabz/secator/issues/597)) ([38fa1bc](https://github.com/freelabz/secator/commit/38fa1bcd76c9c6dbe0bc85c9c8c707ae642b9830))


### Bug Fixes

* better options overrides for CLI ([#596](https://github.com/freelabz/secator/issues/596)) ([74e256b](https://github.com/freelabz/secator/commit/74e256b434d36f1e16390f8d06571e726517f5ce))
* worker quiet option ([#602](https://github.com/freelabz/secator/issues/602)) ([9b2c084](https://github.com/freelabz/secator/commit/9b2c08458e3412a89ec39547a728a26885fe1162))

## [0.11.1](https://github.com/freelabz/secator/compare/v0.11.0...v0.11.1) (2025-04-23)


### Bug Fixes

* fping ret code ([#593](https://github.com/freelabz/secator/issues/593)) ([f2d0982](https://github.com/freelabz/secator/commit/f2d0982ea665a08d24afd3f80c8f976811daa397))
* ghsa lookups, startup file downloads ([#592](https://github.com/freelabz/secator/issues/592)) ([021bf11](https://github.com/freelabz/secator/commit/021bf11b6cd7d9ecb5dd95b45d6411d1feeeb86c))
* wordlist dynamic download ([#595](https://github.com/freelabz/secator/issues/595)) ([9a859ae](https://github.com/freelabz/secator/commit/9a859ae8f391bb73263b356ef166f5685683c30f))

## [0.11.0](https://github.com/freelabz/secator/compare/v0.10.0...v0.11.0) (2025-04-22)


### Features

* **celery:** simplify task runner logic ([#574](https://github.com/freelabz/secator/issues/574)) ([9eb057c](https://github.com/freelabz/secator/commit/9eb057cee0afcba93e2f5d7d1d9a4807c1ecb1fc))
* **output_types:** add Certificate output type ([#459](https://github.com/freelabz/secator/issues/459)) ([179f915](https://github.com/freelabz/secator/commit/179f9154d9886245c16b9c38365365b08ee4afb9))
* restore nmap defaults, del port_scan, mod host_recon ([#581](https://github.com/freelabz/secator/issues/581)) ([e0c7c58](https://github.com/freelabz/secator/commit/e0c7c58c11b462ac161263e2550064387b5c0ff5))
* **runner:** core improvements ([#582](https://github.com/freelabz/secator/issues/582)) ([11f2dd3](https://github.com/freelabz/secator/commit/11f2dd3cbcf16139e3495b9cb54da6fdff0d95e6))
* **task:** arjun integration ([#504](https://github.com/freelabz/secator/issues/504)) ([be7f80c](https://github.com/freelabz/secator/commit/be7f80cee0a9251cca6b5e55f4293e8881516f7a))
* **tasks:** add wpprobe ([#557](https://github.com/freelabz/secator/issues/557)) ([d413097](https://github.com/freelabz/secator/commit/d4130971ac0b7fc9f6e357d3e0f17fc6d6d60004))
* **tasks:** gitleaks integration ([#441](https://github.com/freelabz/secator/issues/441)) ([e6d5830](https://github.com/freelabz/secator/commit/e6d58308a64dc018c1706854795eac2c6d88adc4))
* **tasks:** trivy integration ([#460](https://github.com/freelabz/secator/issues/460)) ([f7169cf](https://github.com/freelabz/secator/commit/f7169cfdb32697b25c59f1106b8da80eb6540ab2))
* **tasks:** wafw00f integration ([#471](https://github.com/freelabz/secator/issues/471)) ([b9b80b0](https://github.com/freelabz/secator/commit/b9b80b06449f863b117350e4be3acb9f14a59ca8))
* **task:** testssl.sh integration ([#484](https://github.com/freelabz/secator/issues/484)) ([7c65d60](https://github.com/freelabz/secator/commit/7c65d605eedc0f63ace2724fff5b584314065ccb))


### Bug Fixes

* add debug of tasks unit tests, internal tasks not added to cmd, add display flag for options ([#587](https://github.com/freelabz/secator/issues/587)) ([3980234](https://github.com/freelabz/secator/commit/3980234d968a893940736daa2bb347951190bce1))
* add default user agent and remove ffuf recursion ([#586](https://github.com/freelabz/secator/issues/586)) ([332d1bd](https://github.com/freelabz/secator/commit/332d1bd4a63f8338bc9425ccd92d5188fc6e983e))
* **celery:** kill worker in solo mode ([#568](https://github.com/freelabz/secator/issues/568)) ([c2fd107](https://github.com/freelabz/secator/commit/c2fd107ea1c4248c3eba518dfdc6d777eff8ef15))
* help shorthand flag -h ([#591](https://github.com/freelabz/secator/issues/591)) ([ea3a4ce](https://github.com/freelabz/secator/commit/ea3a4ceb4c8dec14caf2fdde7e6ad39b03695cfd))
* installer and x-platform issues ([#590](https://github.com/freelabz/secator/issues/590)) ([8ce1e1e](https://github.com/freelabz/secator/commit/8ce1e1eaf2e80249060035ffe27fef330c54f366))
* **installer:** support single binary download ([#588](https://github.com/freelabz/secator/issues/588)) ([bc799b9](https://github.com/freelabz/secator/commit/bc799b9da4e34b8974d92790ac185db4f5884472))
* thread is_started ([9b6c6bb](https://github.com/freelabz/secator/commit/9b6c6bb244a3434db3d398160918bc807288a9ad))
* wordlist not loaded when local path is provided ([#572](https://github.com/freelabz/secator/issues/572)) ([ef071a9](https://github.com/freelabz/secator/commit/ef071a9aa430220b5cfe0dcb5db271512339a140))
* wpscan ignore main redirect and ssl ignore ([#577](https://github.com/freelabz/secator/issues/577)) ([35c445d](https://github.com/freelabz/secator/commit/35c445dc9a669c8f73764b712c13e983d7598f90))

## [0.10.0](https://github.com/freelabz/secator/compare/v0.9.4...v0.10.0) (2025-03-04)


### Features

* **celery:** add single pool job processing options ([#558](https://github.com/freelabz/secator/issues/558)) ([cca9797](https://github.com/freelabz/secator/commit/cca9797339ed95c15ef42604ba9bf897a76da766))


### Bug Fixes

* add poll queue and re-route tasks to it when chunked ([#562](https://github.com/freelabz/secator/issues/562)) ([b9e7576](https://github.com/freelabz/secator/commit/b9e7576dcd46db0e95df09dc8beafb762314cc39))
* **config:** disable key not found error message (too verbose) ([#563](https://github.com/freelabz/secator/issues/563)) ([3b044da](https://github.com/freelabz/secator/commit/3b044da14f3e399e03e10c97566a25e858e7e7d6))
* **katana:** add -no-sandbox option ([#566](https://github.com/freelabz/secator/issues/566)) ([50cf2fe](https://github.com/freelabz/secator/commit/50cf2fef5eaa1b7cf67c691360e3349b7bf7bfbe))
* mongodb document bug ([#564](https://github.com/freelabz/secator/issues/564)) ([29c6af4](https://github.com/freelabz/secator/commit/29c6af4f3a2a49ac973f7193ca334f56e7b178d5))
* reset nuclei input chunk size ([#561](https://github.com/freelabz/secator/issues/561)) ([683b9ef](https://github.com/freelabz/secator/commit/683b9efb28d2425961e2e64c31b9af5cb07c0923))

## [0.9.4](https://github.com/freelabz/secator/compare/v0.9.3...v0.9.4) (2025-02-25)


### Bug Fixes

* **nuclei:** set input_chunk_size to 1 ([cf6bda1](https://github.com/freelabz/secator/commit/cf6bda19e97754a3560e2ed17bfb83c87d889f1e))

## [0.9.4](https://github.com/freelabz/secator/compare/v0.9.3...v0.9.4) (2025-02-25)


### Bug Fixes

* **nuclei:** set input_chunk_size to 1 ([cf6bda1](https://github.com/freelabz/secator/commit/cf6bda19e97754a3560e2ed17bfb83c87d889f1e))

## [0.9.3](https://github.com/freelabz/secator/compare/v0.9.2...v0.9.3) (2025-02-24)


### Bug Fixes

* add celery monitoring opts ([#552](https://github.com/freelabz/secator/issues/552)) ([51681d3](https://github.com/freelabz/secator/commit/51681d3dad12570a6483c30dda82a40e81675c2e))
* update tasks profiles ([#553](https://github.com/freelabz/secator/issues/553)) ([cebc50a](https://github.com/freelabz/secator/commit/cebc50a9139f31f5315e5e290e90807744df9db3))

## [0.9.2](https://github.com/freelabz/secator/compare/v0.9.1...v0.9.2) (2025-02-23)


### Bug Fixes

* warning bug ([#550](https://github.com/freelabz/secator/issues/550)) ([3853d47](https://github.com/freelabz/secator/commit/3853d4781f4b135ddbf5eab8ccaf5bbf02feb2e0))

## [0.9.1](https://github.com/freelabz/secator/compare/v0.9.0...v0.9.1) (2025-02-22)


### Bug Fixes

* add celery broker transport options ([#547](https://github.com/freelabz/secator/issues/547)) ([3703d1e](https://github.com/freelabz/secator/commit/3703d1e10dd605b9c631ff6084713beb36bda469))
* add celery opts required for remote ([#544](https://github.com/freelabz/secator/issues/544)) ([36d1f2d](https://github.com/freelabz/secator/commit/36d1f2dadbd601ad8866e0b4ada485e3d26ec1b6))
* bbot port not cast as int ([#542](https://github.com/freelabz/secator/issues/542)) ([744553c](https://github.com/freelabz/secator/commit/744553c597869e0c4811214a00ead740b4dcd2e9))
* change main dockerfile path ([#546](https://github.com/freelabz/secator/issues/546)) ([6a2faf6](https://github.com/freelabz/secator/commit/6a2faf6966db2bf340311815a46ff4c347c8c136))
* cli bug warning ([#543](https://github.com/freelabz/secator/issues/543)) ([ca44b12](https://github.com/freelabz/secator/commit/ca44b12dcc5e4869753dc1d186adabd77825ee7e))
* update Dockerfile symlink ([#549](https://github.com/freelabz/secator/issues/549)) ([1b2bdcf](https://github.com/freelabz/secator/commit/1b2bdcf37eabad7150420a8893bb064a9f9c41cb))
* **wpscan:** set vuln confidence ([#548](https://github.com/freelabz/secator/issues/548)) ([0d8f13d](https://github.com/freelabz/secator/commit/0d8f13d7830906654778910c3e0e259962e31276))

## [0.9.0](https://github.com/freelabz/secator/compare/v0.8.2...v0.9.0) (2025-02-21)


### Features

* add cleanup option to secator install tools ([#530](https://github.com/freelabz/secator/issues/530)) ([bcc11c2](https://github.com/freelabz/secator/commit/bcc11c24e628b527111b1890b3810bf60be14448))
* add warning if bin dir is not in path ([#528](https://github.com/freelabz/secator/issues/528)) ([59ca31e](https://github.com/freelabz/secator/commit/59ca31e3e4bb07680762213d6f5722afb9586519))
* improve dockerfile size with multi-stage build ([#534](https://github.com/freelabz/secator/issues/534)) ([ceb3652](https://github.com/freelabz/secator/commit/ceb3652371669bfce525a5e26c38e88e9e03356f))


### Bug Fixes

* bbot screenshots copy ([#540](https://github.com/freelabz/secator/issues/540)) ([2cea982](https://github.com/freelabz/secator/commit/2cea9825cf73fb97546c38793c7f280db7c99822))
* install chromium in httpx ([#541](https://github.com/freelabz/secator/issues/541)) ([1965619](https://github.com/freelabz/secator/commit/19656198351fc0b40f71aeb7fb20035db6b89a37))
* miscellaneous bugfixes ([#533](https://github.com/freelabz/secator/issues/533)) ([b8c0edf](https://github.com/freelabz/secator/commit/b8c0edf30882bb030dbb6b376e264850d3905307))
* restore colors to rich defaults to honor TERM and NO_COLOR ([#524](https://github.com/freelabz/secator/issues/524)) ([982fc55](https://github.com/freelabz/secator/commit/982fc55a60c03d03bf871727fafdf6840dab0908))
* secator update command ([#538](https://github.com/freelabz/secator/issues/538)) ([cf73def](https://github.com/freelabz/secator/commit/cf73def36de7e9e8522d795922daae02252792fd))

## [0.8.2](https://github.com/freelabz/secator/compare/v0.8.1...v0.8.2) (2025-02-10)


### Bug Fixes

* random proxy bug ([#433](https://github.com/freelabz/secator/issues/433)) ([a437684](https://github.com/freelabz/secator/commit/a4376844b7dea55e8951fe578d5631688728e503))

## [0.8.1](https://github.com/freelabz/secator/compare/v0.8.0...v0.8.1) (2025-02-07)


### Bug Fixes

* reduce docker image size ([#516](https://github.com/freelabz/secator/issues/516)) ([28d8fa3](https://github.com/freelabz/secator/commit/28d8fa379a88a1af73df7edfda28c0270f521bb4))

## [0.8.0](https://github.com/freelabz/secator/compare/v0.7.0...v0.8.0) (2025-02-06)


### Features

* add alpine to msfinstall script ([cf921fd](https://github.com/freelabz/secator/commit/cf921fd7e7f31f6e37c14e5831f5e4d3aa087f44))
* add install support for multiple distribs ([#514](https://github.com/freelabz/secator/issues/514)) ([19d1317](https://github.com/freelabz/secator/commit/19d131760221cf6c92a6f60e29ceb236eb7e0640))
* **config:** load wordlists from URLs and config values ([#498](https://github.com/freelabz/secator/issues/498)) ([d537952](https://github.com/freelabz/secator/commit/d537952cc0065de2053479ab75927321b8032e41))
* **nmap:** lookup and correlate exploits with CVE ids ([#489](https://github.com/freelabz/secator/issues/489)) ([988edcb](https://github.com/freelabz/secator/commit/988edcbb1f5855f64a96dd5b1cc16c0c10256cc6))
* **runner:** add previous results to runner results ([#503](https://github.com/freelabz/secator/issues/503)) ([2c490fb](https://github.com/freelabz/secator/commit/2c490fb2d5d358785c22849716f78f158c975766))


### Bug Fixes

* **cli:** various fixes to report commands ([#507](https://github.com/freelabz/secator/issues/507)) ([ee715dd](https://github.com/freelabz/secator/commit/ee715dd9cba75a1e1a3ff12ec98ccbdae8c48675))
* **docs:** update docker-compose.yml ([#462](https://github.com/freelabz/secator/issues/462)) ([3140ee2](https://github.com/freelabz/secator/commit/3140ee25dd69aa387e3b100719a67609c099219b))
* **install:** strict healthcheck, better version parsing, install fixes ([#496](https://github.com/freelabz/secator/issues/496)) ([7d6e071](https://github.com/freelabz/secator/commit/7d6e0719dc3a83fb6ae47b2898bb63d43c03f685))
* misc bug fixes ([#511](https://github.com/freelabz/secator/issues/511)) ([16b50c4](https://github.com/freelabz/secator/commit/16b50c481da5be9b62cbb93effd9464a581e57a6))
* **msfconsole:** bug fixes ([#488](https://github.com/freelabz/secator/issues/488)) ([a54077d](https://github.com/freelabz/secator/commit/a54077d5cbcf5518f73300edf4db9a2000017ec5))
* msfinstall script ([171f868](https://github.com/freelabz/secator/commit/171f868d07c4c29444fca7487b7ea9d25148b295))
* **naabu:** change localhost to 127.0.0.1 before run ([#501](https://github.com/freelabz/secator/issues/501)) ([d0938ba](https://github.com/freelabz/secator/commit/d0938bac31de3d820e6dee53b61f9458fcd1a424))
* **naabu:** convert localhost to 127.0.0.1 and back ([#502](https://github.com/freelabz/secator/issues/502)) ([935ee65](https://github.com/freelabz/secator/commit/935ee65c13db90e8e6479d189947b48302fb5db1))
* **runner:** duplicate prints in runner due to processing of existing results ([#509](https://github.com/freelabz/secator/issues/509)) ([602cdf0](https://github.com/freelabz/secator/commit/602cdf0445a5ece0c1d50ae04ff1266705cff71b))
* syntax warnings ([#508](https://github.com/freelabz/secator/issues/508)) ([54fb8cd](https://github.com/freelabz/secator/commit/54fb8cdb3f8f8cd3a42a28ce5f8d5f45e9c50295))
* **template:** bugfix for compound group keys ([#487](https://github.com/freelabz/secator/issues/487)) ([b3e7327](https://github.com/freelabz/secator/commit/b3e73274426f09a5e940f5932ae09e7eb1f592d7))
* **tests:** update wpscan integration test ([#490](https://github.com/freelabz/secator/issues/490)) ([1493063](https://github.com/freelabz/secator/commit/1493063f236f33f6ed1ec37a1359e859f51ecd53))
* update cve circl search ([#506](https://github.com/freelabz/secator/issues/506)) ([6e10e4a](https://github.com/freelabz/secator/commit/6e10e4aa2f7013dce4941688d98bda0253588bfc))
* various fixes ([#515](https://github.com/freelabz/secator/issues/515)) ([a88c5a7](https://github.com/freelabz/secator/commit/a88c5a7e9a0ec01f4824e427474a7bd115008b5d))

## [0.7.0](https://github.com/freelabz/secator/compare/v0.6.0...v0.7.0) (2024-11-13)


### Features

* **`bup`:** add proxy option and progress indicator ([#444](https://github.com/freelabz/secator/issues/444)) ([d5c63c8](https://github.com/freelabz/secator/commit/d5c63c81c6465a142ce70e4800effc02d526a243))
* **`dnsx`:** add IP output type on dnsx A record  ([#426](https://github.com/freelabz/secator/issues/426)) ([629439e](https://github.com/freelabz/secator/commit/629439e459a6eefd5cbe68e9fc3a317371ba7987))
* **`naabu`/`nmap`:** help for defaults and change workflow opts ([#438](https://github.com/freelabz/secator/issues/438)) ([4dd0055](https://github.com/freelabz/secator/commit/4dd00556648e691a093887d294325b00409ac04a))
* **`nmap`:** add udp scan (`-sU`) and change default scan opts ([#418](https://github.com/freelabz/secator/issues/418)) ([36c6ff3](https://github.com/freelabz/secator/commit/36c6ff3766f88ac311c1bfea86a1b5e8686dd94e))
* add url_bypass workflow based on bup ([e96b1bc](https://github.com/freelabz/secator/commit/e96b1bc9906cd2f9aa3eb5b3770594811f242abd))
* chunk dalfox input by 1 ([#443](https://github.com/freelabz/secator/issues/443)) ([26c38d7](https://github.com/freelabz/secator/commit/26c38d79e89be3d35f464e89c6973b7beadb6ac4))
* **cli:** misc bug fixes and features ([#445](https://github.com/freelabz/secator/issues/445)) ([fccfdb8](https://github.com/freelabz/secator/commit/fccfdb8ca38dcd3a2c559429a7d58d46ecac49a6))
* **hooks:** explicit output type yield in static hooks ([#439](https://github.com/freelabz/secator/issues/439)) ([2d1f8e6](https://github.com/freelabz/secator/commit/2d1f8e6b7b77210028efe2c2c56866efbd6b0152))
* **katana:** add form_fill option ([#419](https://github.com/freelabz/secator/issues/419)) ([bebddb1](https://github.com/freelabz/secator/commit/bebddb1e2fae460403adda2d84b9ae515ca977aa))
* **refactor:** improve performance, add on_interval hook, rework CLI opts ([#473](https://github.com/freelabz/secator/issues/473)) ([4a22a70](https://github.com/freelabz/secator/commit/4a22a7082fe1edf50644034cfc54b11653b47aa4))
* **runner:** add GCS driver and secator threads ([#476](https://github.com/freelabz/secator/issues/476)) ([cae475a](https://github.com/freelabz/secator/commit/cae475a2fe15742ccd80d40c28ad41aa1ffc5348))
* **runner:** add skip_if_no_inputs to workflows ([#482](https://github.com/freelabz/secator/issues/482)) ([5546b82](https://github.com/freelabz/secator/commit/5546b82756d6aad0d227072d5a3b1149c44306e8))
* **runner:** on serialized hooks ([#424](https://github.com/freelabz/secator/issues/424)) ([fde6cd7](https://github.com/freelabz/secator/commit/fde6cd7f6cba015b08b370bfd14b0aca3f4a4018))
* **runner:** rework Celery core and mix fixes ([#450](https://github.com/freelabz/secator/issues/450)) ([b72f152](https://github.com/freelabz/secator/commit/b72f15286bb29ae60568309907d4dad41d4fbacb))
* sudo prompt check test ([#432](https://github.com/freelabz/secator/issues/432)) ([f45b123](https://github.com/freelabz/secator/commit/f45b1230fd6313342ebdda5a359c1285f2d80aa8))
* sudo prompts in non-tty mode ([#431](https://github.com/freelabz/secator/issues/431)) ([0e26b55](https://github.com/freelabz/secator/commit/0e26b55c168bfd69c212bc7667ef1b97e89e6bd5))
* **tasks:** bbot integration ([#375](https://github.com/freelabz/secator/issues/375)) ([2f0dea4](https://github.com/freelabz/secator/commit/2f0dea4f4cac3370129d0adf0000c8d0efa54361))
* **tasks:** bup integration ([#398](https://github.com/freelabz/secator/issues/398)) ([ed636aa](https://github.com/freelabz/secator/commit/ed636aad7d90baa7b3b73baebc8f5be002dd796a))


### Bug Fixes

* **cli:** proper opts override for workflows ([#436](https://github.com/freelabz/secator/issues/436)) ([1d1eaa3](https://github.com/freelabz/secator/commit/1d1eaa3283b3d5e9650b452e3865476e6a60a086))
* **dalfox:** restore input_chunk_size to default ([8f0a3b4](https://github.com/freelabz/secator/commit/8f0a3b4976e20afc2fb708483c7f8885b2b9f3d9))
* dnsx parsing output loading error ([#422](https://github.com/freelabz/secator/issues/422)) ([b9e98da](https://github.com/freelabz/secator/commit/b9e98da2b5378957076e1d8f0afd3948d5bcb5f6))
* empty CVE should pass ([#478](https://github.com/freelabz/secator/issues/478)) ([0644d68](https://github.com/freelabz/secator/commit/0644d68ccb92a4c38e8210e39f14f0850d84348d))
* gcs bug with empty paths ([549ac4c](https://github.com/freelabz/secator/commit/549ac4c8e7391a829cf1a6c5a43ad291bec1b34a))
* gcs bug with empty paths ([2d57e1a](https://github.com/freelabz/secator/commit/2d57e1ad4669587cf0abb0a59b0918cf72107d72))
* get_opt_value default value and reorg hooks ([#429](https://github.com/freelabz/secator/issues/429)) ([a44a36d](https://github.com/freelabz/secator/commit/a44a36d37f888787927ec6dfc891e86dab071aa4))
* mix bugfixes for stable release ([b743925](https://github.com/freelabz/secator/commit/b7439258c9cdadc7bd14a0a0b49e2db2d0f5b537))
* nmap defaults ([396f68a](https://github.com/freelabz/secator/commit/396f68a325a5a8f1a9379d314979dbf85a9c95c7))
* **nmap:** undefined service name ([#437](https://github.com/freelabz/secator/issues/437)) ([596f1af](https://github.com/freelabz/secator/commit/596f1aff53e9add73e1587497aee82465d212300))
* runner opts processing ([#477](https://github.com/freelabz/secator/issues/477)) ([d788e9d](https://github.com/freelabz/secator/commit/d788e9d3e508a849119d418bcc5ce371c6c53c6c))
* runner toDict() errors ([#475](https://github.com/freelabz/secator/issues/475)) ([b43c866](https://github.com/freelabz/secator/commit/b43c8669808651368536fa121be2ce79de7556aa))
* **runner:** bug with no inputs ([#483](https://github.com/freelabz/secator/issues/483)) ([4db7b46](https://github.com/freelabz/secator/commit/4db7b460a949e6b74b5837f0f1e3b5ca51b39094))
* **url_vuln:** repair bad condition ([214c8ab](https://github.com/freelabz/secator/commit/214c8abf7cad4916c8301ff056d894cc0bc26b28))


### Documentation

* add package json ([#415](https://github.com/freelabz/secator/issues/415)) ([f9a7c2f](https://github.com/freelabz/secator/commit/f9a7c2fc5df11506cce0d81babf1f7790b80465a))

## [0.6.0](https://github.com/freelabz/secator/compare/v0.5.2...v0.6.0) (2024-07-25)


### Features

* add duplicate finder to mongodb hooks ([#409](https://github.com/freelabz/secator/issues/409)) ([fb0e11c](https://github.com/freelabz/secator/commit/fb0e11cd2b64bf51bc862f47243c8c0602d3d5e9))
* basic helm chart ([#408](https://github.com/freelabz/secator/issues/408)) ([6b2f84f](https://github.com/freelabz/secator/commit/6b2f84f61bd8eccf2cdd61b6ffdc2eb4489240bc))


### Bug Fixes

* Dockerfile broken apt install ([#407](https://github.com/freelabz/secator/issues/407)) ([c023279](https://github.com/freelabz/secator/commit/c02327968ecea816004636801684b336735df439))
* **tasks:** duplicate meta opt entry ([#401](https://github.com/freelabz/secator/issues/401)) ([ae56aa6](https://github.com/freelabz/secator/commit/ae56aa62f5a18936a1787547e37bbe636e6e43c3))

## [0.5.2](https://github.com/freelabz/secator/compare/v0.5.1...v0.5.2) (2024-05-07)


### Bug Fixes

* **nuclei,katana:** add -sr flag and write http responses and screenshot to correct folder ([#395](https://github.com/freelabz/secator/issues/395)) ([1a51790](https://github.com/freelabz/secator/commit/1a51790c9231f593631c2780b6d5e0fa89f1aa55))

## [0.5.1](https://github.com/freelabz/secator/compare/v0.5.0...v0.5.1) (2024-05-06)


### Bug Fixes

* **output:** add headers to Url and print HTTP method when not GET ([#390](https://github.com/freelabz/secator/issues/390)) ([5a87d7b](https://github.com/freelabz/secator/commit/5a87d7b8bc1dd098999f3864952e98068fd32efc))
* **report:** do not remove duplicate in reports by default ([#392](https://github.com/freelabz/secator/issues/392)) ([7d74ae8](https://github.com/freelabz/secator/commit/7d74ae80bfd99c31714a5e7e25f2bd1caa642eb4))

## [0.5.0](https://github.com/freelabz/secator/compare/v0.4.1...v0.5.0) (2024-05-03)


### Features

* add searchsploit output fields ([#278](https://github.com/freelabz/secator/issues/278)) ([00872c4](https://github.com/freelabz/secator/commit/00872c4a7f9b1ec76ee1bfd7a00919d53cbdb30a))
* **cli:** add report list / export commands ([#367](https://github.com/freelabz/secator/issues/367)) ([ab396a3](https://github.com/freelabz/secator/commit/ab396a3098c6d4c46cf9c9b29bd5c54579421646))
* **config:** load external tasks from template dir ([#373](https://github.com/freelabz/secator/issues/373)) ([0c63c02](https://github.com/freelabz/secator/commit/0c63c02c8eca477a6752f4af466c4303801019de))


### Bug Fixes

* **cli:** catch JSON parse errors ([#378](https://github.com/freelabz/secator/issues/378)) ([5e3d7f2](https://github.com/freelabz/secator/commit/5e3d7f2d2938a857e7599a429a6cfabf3b12347b))
* **nmap:** resolve -sS tcp syn stealth issue ([#376](https://github.com/freelabz/secator/issues/376)) ([a3efc65](https://github.com/freelabz/secator/commit/a3efc651dfa4d8fa34d611b9aea2e156352fdc45))

## [0.4.1](https://github.com/freelabz/secator/compare/v0.4.0...v0.4.1) (2024-04-30)


### Bug Fixes

* failed addons import ([#368](https://github.com/freelabz/secator/issues/368)) ([aee7ede](https://github.com/freelabz/secator/commit/aee7edeee1e96292e637b9161034f0d628a1f386))
* load dotenv before config import ([#370](https://github.com/freelabz/secator/issues/370)) ([ba2ea8e](https://github.com/freelabz/secator/commit/ba2ea8e3624dda7268d3788c0541fc0d37195358))

## [0.4.0](https://github.com/freelabz/secator/compare/v0.3.6...v0.4.0) (2024-04-27)


### Features

* `nuclei` - add "meta" items to extra_data ([#329](https://github.com/freelabz/secator/issues/329)) ([d986e01](https://github.com/freelabz/secator/commit/d986e01ed10bfd58c57565e24f053cf4ffb165b5))
* add offline mode ([#314](https://github.com/freelabz/secator/issues/314)) ([6b55e99](https://github.com/freelabz/secator/commit/6b55e99a9e60a102afaf71a49148a8aec1b2e3dc))
* add secator configuration loader ([#313](https://github.com/freelabz/secator/issues/313)) ([9b9ab7b](https://github.com/freelabz/secator/commit/9b9ab7b1c394bd77c986fcb755d19d1b887228cf))


### Bug Fixes

* add alias for config command and reload help screenshot ([#324](https://github.com/freelabz/secator/issues/324)) ([3dbc9ad](https://github.com/freelabz/secator/commit/3dbc9adf7a3b12dbf5bdcaa2224297d58b1e2fd8))
* add nmap --top-ports option ([#339](https://github.com/freelabz/secator/issues/339)) ([6352be7](https://github.com/freelabz/secator/commit/6352be7350890c38e521d98b89e7e634ed8c8684))
* add redis addon missing warning on celery worker ([#310](https://github.com/freelabz/secator/issues/310)) ([c0afc3a](https://github.com/freelabz/secator/commit/c0afc3a068140f9811845c05c8d3763d932407de))
* better vuln detection ([#349](https://github.com/freelabz/secator/issues/349)) ([150b603](https://github.com/freelabz/secator/commit/150b6030e6702f599b8a67ba53bef4c2e675e90a))
* **config:** broken list values with 0 or 1 element ([#364](https://github.com/freelabz/secator/issues/364)) ([7ef7a5e](https://github.com/freelabz/secator/commit/7ef7a5e27604df53868d2b670439a0a7150e8af1))
* **docker:** pull remote DockerHub images in Compose ([#363](https://github.com/freelabz/secator/issues/363)) ([dce6d8a](https://github.com/freelabz/secator/commit/dce6d8a5d722aa85c1fc2592f44738b6bfe79b04))
* grype integration test ([#327](https://github.com/freelabz/secator/issues/327)) ([33ddb84](https://github.com/freelabz/secator/commit/33ddb84836965c4bff6fd442c317de240e54ec3f))
* minor config tweaks ([#360](https://github.com/freelabz/secator/issues/360)) ([4631024](https://github.com/freelabz/secator/commit/46310245afe0b0d04a6b333175f28ffeab1659bb))
* next steps highlight ([#326](https://github.com/freelabz/secator/issues/326)) ([528c715](https://github.com/freelabz/secator/commit/528c715e4f20bceb9dbae85e99b707243d556aea))
* proper local file naming for sudo_killer.zip ([#330](https://github.com/freelabz/secator/issues/330)) ([f7e563f](https://github.com/freelabz/secator/commit/f7e563f3a4a20fd38f7167e2bd682ddb3eea6224))
* query CVEs without CPE match ([#321](https://github.com/freelabz/secator/issues/321)) ([d02e09c](https://github.com/freelabz/secator/commit/d02e09cc379afa85df25227f6c0bab4496031d78))
* switch payload sudo_killer to zip ([#318](https://github.com/freelabz/secator/issues/318)) ([2a92dc8](https://github.com/freelabz/secator/commit/2a92dc8d4a71cce71a85bb77747b8af2d5aed6c4))
* task description in remote mode ([#344](https://github.com/freelabz/secator/issues/344)) ([1140611](https://github.com/freelabz/secator/commit/1140611a1129c19bd306db33396ea3fa1bc88f25))
* truncated pickle error ([#334](https://github.com/freelabz/secator/issues/334)) ([663af17](https://github.com/freelabz/secator/commit/663af1777d07c7628a220ee627aece9fc83e6095))


### Documentation

* add VHS demo ([#293](https://github.com/freelabz/secator/issues/293)) ([70454a6](https://github.com/freelabz/secator/commit/70454a60053ef6ce3002565c07ede7b00b14e335))
* update README.md ([a0a19fb](https://github.com/freelabz/secator/commit/a0a19fb24cd297e98cb8716e691ed6fcf11475c6))
* update README.md ([341f5b8](https://github.com/freelabz/secator/commit/341f5b8cd049fd8e33ebfb525de0377d0a659df2))
* Update README.md ([98c986c](https://github.com/freelabz/secator/commit/98c986c644bbe62434c0a2fe72fe9eea606c2e8d))

## [0.3.6](https://github.com/freelabz/secator/compare/v0.3.5...v0.3.6) (2024-04-17)


### Bug Fixes

* broken reports folder on remote workers ([#307](https://github.com/freelabz/secator/issues/307)) ([9a7a1f1](https://github.com/freelabz/secator/commit/9a7a1f1c449c688701b02be66e98d3434073bbb0))
* searchsploit install ([#306](https://github.com/freelabz/secator/issues/306)) ([040cfaf](https://github.com/freelabz/secator/commit/040cfaf6968ae120241fdd6a74a9a6cd5fa0631d))

## [0.3.5](https://github.com/freelabz/secator/compare/v0.3.4...v0.3.5) (2024-04-17)


### Bug Fixes

* Celery control folder ([#298](https://github.com/freelabz/secator/issues/298)) ([3cbc0a3](https://github.com/freelabz/secator/commit/3cbc0a37d06c9b3a20eb0005b1cb68b484d22d15))
* remove pkg_resources in favor of packaging ([#304](https://github.com/freelabz/secator/issues/304)) ([6cf478c](https://github.com/freelabz/secator/commit/6cf478c1f1c4b7363d1710e634686ede8a209594))
* typo in `requires-python` in pyproject.toml ([#303](https://github.com/freelabz/secator/issues/303)) ([7a7766c](https://github.com/freelabz/secator/commit/7a7766caba0faa98406764fa1bb5ad2eae346302))


### Documentation

* update README.md ([8f1b1c1](https://github.com/freelabz/secator/commit/8f1b1c1cb852a88d80aa15379962aaa36afc7635))
* update SECURITY.md ([6518dd6](https://github.com/freelabz/secator/commit/6518dd646c0358e661e186edf28b4fb0494bf712))

## [0.3.4](https://github.com/freelabz/secator/compare/v0.3.3...v0.3.4) (2024-04-15)


### Bug Fixes

* install cariddi from GitHub releases ([#290](https://github.com/freelabz/secator/issues/290)) ([21c9078](https://github.com/freelabz/secator/commit/21c90787713fc08fcf375b37b144a4b86ebc49ee))
* install cariddi from GitHub releases ([#292](https://github.com/freelabz/secator/issues/292)) ([8be216b](https://github.com/freelabz/secator/commit/8be216b01cb2fbc82aca7be32fc190adf17bda52))

## [0.3.3](https://github.com/freelabz/secator/compare/v0.3.2...v0.3.3) (2024-04-13)


### Bug Fixes

* tools install ([#288](https://github.com/freelabz/secator/issues/288)) ([0608a1f](https://github.com/freelabz/secator/commit/0608a1f408551942fca3c729b975b1acbb588903))


### Documentation

* update Docker instructions ([21afd3f](https://github.com/freelabz/secator/commit/21afd3fea06bb2f8ca11a37ec14a5a78d5c0ecb1))

## [0.3.2](https://github.com/freelabz/secator/compare/v0.3.1...v0.3.2) (2024-04-12)


### Bug Fixes

* do not create scripts/ folder ([#273](https://github.com/freelabz/secator/issues/273)) ([8fdaf09](https://github.com/freelabz/secator/commit/8fdaf09d4d1f3fbac7def995b99e9bc4f4f5020d))
* health table padding ([#274](https://github.com/freelabz/secator/issues/274)) ([4f976bd](https://github.com/freelabz/secator/commit/4f976bdaecef7c29a2c6b21ddb29299745dfe5c9))
* install script ([#276](https://github.com/freelabz/secator/issues/276)) ([e27b339](https://github.com/freelabz/secator/commit/e27b3391ea3a5c5a7898d3c02a5f409be44255f8))


### Documentation

* update docker setup ([#279](https://github.com/freelabz/secator/issues/279)) ([9b56e75](https://github.com/freelabz/secator/commit/9b56e75b114f294d222660dbae4f2e6b5e1369cd))

## [0.3.1](https://github.com/freelabz/secator/compare/v0.3.0...v0.3.1) (2024-04-11)


### Bug Fixes

* download default wordlists if missing ([#261](https://github.com/freelabz/secator/issues/261)) ([7bec2a4](https://github.com/freelabz/secator/commit/7bec2a46d054aa7d3702eb77d25b9f791f5cc9c5))
* rework init & tools install ([#271](https://github.com/freelabz/secator/issues/271)) ([6c477fc](https://github.com/freelabz/secator/commit/6c477fc99d5f1dd625423ba27dc563acc50194bf))
* wrong hook name in debug output ([#262](https://github.com/freelabz/secator/issues/262)) ([f2ee367](https://github.com/freelabz/secator/commit/f2ee36779615bd2c1ef1f80679a9cc77e9e592d6))

## [0.3.0](https://github.com/freelabz/secator/compare/v0.2.0...v0.3.0) (2024-04-09)


### Features

* add health command and update check ([#258](https://github.com/freelabz/secator/issues/258)) ([289b86a](https://github.com/freelabz/secator/commit/289b86ac2c278f02102d8824d3de5cf71e3778ae))
* rework install to use pre-packaged binaries when possible ([#253](https://github.com/freelabz/secator/issues/253)) ([b391fe8](https://github.com/freelabz/secator/commit/b391fe8cfdf991b50435c4f53f470e3cea0150ee))


### Bug Fixes

* health -json output ([#257](https://github.com/freelabz/secator/issues/257)) ([4477bb2](https://github.com/freelabz/secator/commit/4477bb25170e80fca1be5985a3b198dd7b423e5f))
* txt output bug ([#256](https://github.com/freelabz/secator/issues/256)) ([fca301d](https://github.com/freelabz/secator/commit/fca301d24c5d9999fef9ae13b8e64c099a65ab95))

## [0.2.0](https://github.com/freelabz/secator/compare/v0.1.1...v0.2.0) (2024-04-08)


### Features

* add build & release CLI commands ([#247](https://github.com/freelabz/secator/issues/247)) ([775eba1](https://github.com/freelabz/secator/commit/775eba16d3a6f9d8cbc83f81daed85fb806fe6db))


### Bug Fixes

* docker build & push ([#250](https://github.com/freelabz/secator/issues/250)) ([7cebd9f](https://github.com/freelabz/secator/commit/7cebd9fe61f6dbb76e9f78fcbcd3514d68204c87))
* install issues & docs ([#243](https://github.com/freelabz/secator/issues/243)) ([0447148](https://github.com/freelabz/secator/commit/0447148c89f13884cbc14579d953e0d3e067cbe2)), closes [#242](https://github.com/freelabz/secator/issues/242) [#241](https://github.com/freelabz/secator/issues/241) [#240](https://github.com/freelabz/secator/issues/240) [#239](https://github.com/freelabz/secator/issues/239)
