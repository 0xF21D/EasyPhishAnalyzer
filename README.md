# EasyPhishAnalyzer

A private phishing-email analyzer that runs entirely in the browser. Paste a message or open an `.eml` file to receive an explainable risk score and practical next steps. No email content is uploaded, stored, or sent to an API.

## What it checks

- Sender, Reply-To, and Return-Path domain mismatches
- SPF, DKIM, and DMARC failures in supplied headers
- Urgency, credential requests, threats, and financial pressure
- Misleading link labels, raw-IP URLs, shorteners, punycode, risky TLDs, and insecure HTTP
- Executable, script, disk-image, macro-enabled, and active-content attachments

The app is intentionally heuristic and transparent. A low score is not proof that a message is safe.

## Privacy model

Analysis happens locally after the application loads:

- Message parsing is browser-side TypeScript.
- Risk scoring is compiled to WebAssembly from `assembly/index.ts`.
- No analytics, remote reputation lookups, cookies, accounts, or application APIs are used.
- Uploaded files are read with the browser `File` API and never leave the device.

## Run locally

Requirements: Node.js 22 or newer.

```bash
npm ci
npm run dev
```

Open `http://localhost:3000`. The development command compiles the WebAssembly module before starting the app.

## Validate a change

```bash
npm test
```

This compiles the WebAssembly engine, creates a production build, tests representative safe and malicious messages, checks the WebAssembly exports, and verifies the rendered page.

## Project structure

```text
assembly/index.ts       WebAssembly risk-scoring engine
lib/analyzer.ts         Browser-side signal extraction and explanations
app/page.tsx            Interactive analyzer interface
public/wasm/            Generated WebAssembly binary and readable WAT output
tests/                  Analyzer, WebAssembly, and render tests
```

## Security notes

Do not use analysis results as the sole basis for trusting an email. If a request is unexpected, verify it using a known website, phone number, or contact method—not details from the message itself.

Please report vulnerabilities privately according to [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
