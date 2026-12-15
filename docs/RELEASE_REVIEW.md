# Zenith VPN 1.0.0 candidate review

Local validation only. References use the candidate source. The current installation was left running on its previous binary.

| Location | Finding | Resolution or remaining check |
|---|---|---|
| engine/wfp_firewall.cpp:318–349, 578–603, 679–695 | App filter creation could fail silently during a policy replacement. | Abort incomplete app block transactions and restore the previous ID list. Test rollback and pause against Windows before release. |
| engine/wfp_firewall.cpp:657 | A folder prefix could include unrelated sibling programs. | Share the directory boundary predicate with rule evaluation. Unit regression included. |
| engine/main.cpp:262, 400 | A concurrent edit could lose its pending flag. Failed syncs had no scheduled retry. | Consume before snapshot and retry reported failures. Test concurrent changes under load. |
| ui_host/webview_bridge.cpp:162, 222–226, 350–401 | Async native requests could outlive the bridge. Missing document and JSON checks. | Limit message sources, validate envelopes, contain exceptions and join workers. Exercise shutdown with a stalled pipe. |
| ui_web/src/App.tsx:111 | Timer queued overlapping event requests. | Ten ticks with unresolved responses produced 10 calls before and 1 after. This synthetic result measures concurrency only. |
| scripts/package_portable.ps1:23 | Rebuilding could erase portable rules. | Stage binaries separately and archive only a clean directory. Verified local configuration hash unchanged and both archived executable hashes equal the build. |
| scripts/live_watchdog.ps1:15 | Forced termination by image name could affect a different process. | Wait on the child handle and stop only that process. Syntax checked, elevated execution pending. |

## Open release checks

- Dynamic permit and global filter helpers still have unchecked individual results. A selected tunnel is not a per-rule installation receipt. Test stale permissions during policy changes, failed commits and recovery. Folder enumeration is limited to depth 8 and 300 executables (engine/wfp_firewall.cpp:635–640).
- Review bounded waits for detached workers at engine/main.cpp:804, engine/divert_engine.cpp:144 and engine/iocp_proxy.cpp:140 under shutdown load. Check token and config file handling on shared installations. No new permission model.
- Verify CPU, working set, RPC latency and reconciliation duration on the same isolated host before and after. Do not infer live performance from browser tests.
- Run all elevated tests on an isolated PC. Verify VPN on, drop and recovery with a free control, locked apps, descendants and a long download. Confirm cleanup. No live or restart behavior has been certified.
- Check keyboard and screen-reader flows in WebView2. Screenshots are offline browser previews. The original had one fixed dark palette.
- Verify CI on GitHub and confirm corresponding source availability and license notices before publishing unsigned binaries.
