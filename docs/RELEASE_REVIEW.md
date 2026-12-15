# Zenith VPN 1.0.0 candidate review

The Windows 11 maintenance session used a separate candidate engine with a watchdog. The original service was restored and rule file hashes matched. No production binary was replaced.

| Location | Finding | Resolution or remaining check |
|---|---|---|
| engine/wfp_firewall.cpp:318–349, 578–603, 679–695 | App filter creation could fail silently during a policy replacement. | Abort incomplete app block transactions and restore the previous ID list. Test rollback and pause against Windows before release. |
| engine/wfp_firewall.cpp:657 | A folder prefix could include unrelated sibling programs. | Share the directory boundary predicate with rule evaluation. Unit regression included. |
| engine/main.cpp:262, 400 | A concurrent edit could lose its pending flag. Failed syncs had no scheduled retry. | Consume before snapshot and retry reported failures. Test concurrent changes under load. |
| ui_host/webview_bridge.cpp:162, 222–226, 350–401 | Async native requests could outlive the bridge. Missing document and JSON checks. | Limit message sources, validate envelopes, contain exceptions and join workers. Exercise shutdown with a stalled pipe. |
| ui_web/src/App.tsx:111 | Timer queued overlapping event requests. | Ten ticks with unresolved responses produced 10 calls before and 1 after. This synthetic result measures concurrency only. |
| scripts/package_portable.ps1:23 | Rebuilding could erase portable rules. | Stage binaries separately and archive only a clean directory. Verified local configuration hash unchanged and both archived executable hashes equal the build. |
| scripts/live_watchdog.ps1:15 | Forced termination by image name could affect a different process. | Wait on the child handle and stop only that process. Syntax checked, elevated execution pending. |

## Observed results

- Native tests passed 23 cases and 239 assertions locally. Elevated tests passed 3 cases and 29 assertions. The candidate executable hashes were checked against the tested build.
- With ExpressVPN disconnected, the adapter was offline, Zenith reported down and Windows selected Wi-Fi. The locked Edge browser, Antigravity, its curl child and a separate locked parent�s child lost access. Unlocked curl and PowerShell still worked. The long download reset after 1,613,025 bytes.
- After reconnection, both split default routes and the selected ExpressVPN interface returned. Separate probes in the same session confirmed internet access for all four, including an established Edge network-service HTTPS connection. The original monitor incorrectly timed out because the disconnected adapter retained a metric-9000 default route. The corrected monitor checks the selected route and is covered by offline tests. It has not been rerun through a complete live cycle.
- One of 72 post-reconnection Antigravity self probes returned no address. Its child and both curl checks succeeded. The sample took about 18 seconds, including process startup and sequential requests. The next sample succeeded. The original probe discarded the error, so the cause remains unknown. New logs distinguish process errors, malformed output, HTTP errors and network failures, with elapsed time. A failed fetch alone does not prove a firewall block.
- Twenty local event requests including PowerShell overhead measured 4.93 ms median and 5.95 ms p95 in the last run. This is a single run, not a before/after engine benchmark.

## Open release checks

- Dynamic permit and global filter helpers still have unchecked individual results. A selected tunnel is not a per-rule installation receipt. Test stale permissions during policy changes, failed commits and recovery. Folder enumeration is limited to depth 8 and 300 executables (engine/wfp_firewall.cpp:635–640).
- Review bounded waits for detached workers at engine/main.cpp:804, engine/divert_engine.cpp:144 and engine/iocp_proxy.cpp:140 under shutdown load. Check token and config file handling on shared installations. No new permission model.
- Verify CPU, working set, RPC latency and reconciliation duration on the same isolated host before and after. Do not infer live performance from browser tests.
- Repeat the corrected automated monitor on an isolated PC. Reboot persistence and other providers remain unverified.
- Check keyboard and screen-reader flows in WebView2. Screenshots are offline browser previews. The original had one fixed dark palette.
- Verify CI on GitHub and confirm corresponding source availability and license notices before publishing unsigned binaries.
