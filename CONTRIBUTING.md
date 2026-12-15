# Contributing to Zenith VPN Firewall

Thank you for your interest in contributing to Zenith VPN Firewall!

## Development Workflow

1. Fetch local SDK dependencies (`third_party/`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\fetch_deps.ps1
   ```
2. Run UI dev server or full build + tests:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\build_all.ps1
   ```
3. Run elevated kernel integration tests (from an Administrator shell):
   ```powershell
   .\build\zenith_live_tests.exe
   ```

## Guidelines

- Keep `shared/` structures backward-compatible with existing `config.json` schemas (`schema_version`).
- Never commit `third_party/`, `build/`, `dist/`, `data/`, `.tok`, or any credentials.
- Ensure all new parser, matching, and rule-evaluation logic includes unit tests in `tests/`.
- Keep the desktop UI concise and free of text clutter—prefer clear icons and `Tooltip` / `InfoTip` hints.

## Live test isolation

Use the README commands for routine builds. The combined build_all.ps1 script also runs live tests unless -SkipTests is passed. Run elevated tests only with permission on an isolated Windows machine without an installed Zenith service or running engine. Tests share firewall provider state with production installations.

For a coordinated VPN drop, close sensitive applications. Run scripts/live_test.ps1 as a normal user with -Label vpn_drop -WatchSeconds 150 and the correct -VpnVendorTag. Approve elevation and follow the prompts. Read build/live_test_result.txt locally. Check locked Edge, Antigravity and child traffic, a long download and an unlocked control. Never commit this log.
