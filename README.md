# Shazu Email Verifier

Standalone receiver email verifier with a single-page HTML UI (`email_verifier.htm`) and a zero-dependency Node.js backend (`server.js`) for live DNS MX + SMTP `RCPT TO` mailbox probing.

## Quick Start

```bash
node server.js
```

Then open `http://localhost:5000` in your browser.

- Upload a `.txt` or `.csv` file, or paste email IDs directly.
- Extracts unique email IDs, validates syntax, detects disposable/role domains, checks live DNS MX records, and probes target mail servers via SMTP `RCPT TO` (port 25).
- Copy or download the verified valid email IDs as `.txt` or `.csv`.
