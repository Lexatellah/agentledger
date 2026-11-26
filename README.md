# AgentLedger v1.0.0
Local-first audit and kill-switch for your browser.

## Does
- Activity timeline, hash-chained (SHA-256, tamper-evident).
- Per-origin blocks (intercepted before page load).
- Opt-in per-site observation of clicks and form submits (never input values).
- Accounts: one-click links to Google/Microsoft/GitHub/Dropbox connected-apps pages.
- Optional encryption: AES-GCM-256, PBKDF2 250k iterations. Session-only key.

## Does NOT
- No network calls, no telemetry, no remote code.
- No OS process monitoring (Playwright, Puppeteer, CDP) â€” needs a native app.
- No text/input/password capture.
- No cross-device sync.

## Install
1. chrome://extensions
2. Enable Developer mode
3. Load unpacked -> select this folder
4. Pin and click

MIT licensed.
