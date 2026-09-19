# CipherVault Developer Testbench

This directory contains the developer testbench and in-page simulator used for testing the extension UI, Web Crypto engine, and content-script autofill outside of an active Chrome extension environment.

## Usage

1. Start a local HTTP server in the repository root:
   ```bash
   python -m http.server 8000
   ```

2. Open the developer testbench in your browser:
   ```
   http://localhost:8000/dev-testbench/index.html
   ```

## Features
- **Popup Preview (`../popup/popup.html`)**: Test vault setup, PBKDF2/AES-GCM unlock, password generator, and item addition.
- **Full Options Dashboard (`../options/options.html`)**: Test the security audit dashboard, 2FA coverage, and CSV import/export.
- **In-Page Form Simulation**: Test in-page badge injection and auto-capture floating prompt.
- **Reset Button**: Easily reset mock local storage with one click to test fresh onboarding.
