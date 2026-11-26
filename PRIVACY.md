# AgentLedger Privacy Policy

**Last updated: November 2026**

AgentLedger is a local-first browser extension. It does not collect, transmit, store on a server, or share any user data.

## What data AgentLedger handles

AgentLedger records the following data **locally on the user's own device only**, in `chrome.storage.local`:

- The URL origin, path, and timestamp of top-level page navigations
- On sites the user explicitly opts into via "Observe this site": click element labels and form submission destination origins
- The user's extension settings (blocks, opt-in origins, optional passphrase for encryption)

AgentLedger does **not** record or handle: typed text, input values, textarea content, password fields, clipboard contents, page content, personal communications, health data, financial data, authentication credentials, location, or any personally identifiable information.

## Where the data goes

Nowhere. AgentLedger makes zero network requests. All data stays in `chrome.storage.local` on the user's device. There is no backend, no server, no analytics service, no third-party service of any kind.

## User control

The user can:

- View the full log at any time in the Activity tab
- Export the log as JSON from the Settings page
- Clear the log at any time from the Settings page
- Encrypt the log with a passphrase (AES-GCM-256, PBKDF2 250,000 iterations)
- Uninstall the extension, which removes all stored data

## Third parties

No data is sold, transferred, or shared with any third party for any purpose. AgentLedger has no third-party dependencies, no analytics, and no advertising.

## Contact

For privacy questions, open an issue at:
https://github.com/Lexatellah/agentledger/issues

## Source code

AgentLedger is open source and MIT licensed. The full source is available at:
https://github.com/Lexatellah/agentledger