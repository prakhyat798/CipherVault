# CipherVault 🛡️ - Zero-Knowledge Password Vault, 2FA Authenticator & Security Container

![Manifest V3](https://img.shields.io/badge/Manifest-V3-blue?style=for-the-badge&logo=googlechrome)
![Security](https://img.shields.io/badge/Security-AES--256--GCM-green?style=for-the-badge&logo=bitwarden)
![2FA Authenticator](https://img.shields.io/badge/2FA-RFC%206238%20TOTP-orange?style=for-the-badge&logo=authy)
![Audit Status](https://img.shields.io/badge/Audit-Remediated%20%26%20Hardened-brightgreen?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-purple?style=for-the-badge)

**CipherVault** is a hardened, zero-knowledge **Manifest V3 browser extension** engineered with native browser cryptography (**Web Crypto API**). It encrypts credentials and **2FA Authenticator secret keys** client-side using **AES-256-GCM** with key derivation via **PBKDF2 (SHA-256, 100,000 iterations)**.

---

## 🌟 Technical Highlights

- **Zero-Knowledge Client-Side Encryption**: Raw passwords & 2FA secret keys never touch storage unencrypted.
- **AES-GCM Sentinel Authentication**: Eliminates stored password hashes. Master password validity is authenticated via an authenticated ciphertext sentinel (`authCheck`).
- **Built-in 2FA TOTP Authenticator**: Google Authenticator & Microsoft Authenticator compatible (RFC 6238). Generates ticking 6-digit TOTP codes every 30 seconds using Web Crypto HMAC-SHA1.
- **Automatic Password Capture ("Save Password?")**: Automatically detects form submissions on web pages, extracts credentials, and displays a glassmorphic floating prompt: *"Save Password to CipherVault?"*.
- **Shadow DOM UI Isolation**: All in-page autofill modals, badges, and auto-capture prompts are encapsulated inside an isolated Shadow DOM (`#ciphervault-extension-root`), preventing host page CSS or script tampering.
- **Strict Anti-Phishing Domain Matching**: Exact hostname and subdomain suffix verification prevents credentials from leaking to lookalike or attacker-controlled domains (e.g., `paypal.com.attacker.com`).
- **Manifest V3 Compliance**: Built with modern service workers (`background.js`), background alarm timers, and context menus.
- **Real-Time Security Health & 2FA Audit**: Automated calculation of vault health score (0-100%), 2FA adoption rate, weak password detection, cross-site password reuse warnings, and password aging alerts.

---

## 🛡️ Security Audit & Hardening (v1.1.0)

CipherVault has undergone a rigorous security and cryptographic audit, resolving all critical vulnerabilities:

| Vulnerability Remediated | Description & Hardening Applied |
| :--- | :--- |
| **Sentinel Authentication** | Replaced single-round SHA-256 password hash storage with AES-256-GCM authenticated sentinel verification (`createAuthCheck` / `verifyKey`). Zero password hashes are stored in local storage. |
| **Unbiased CSPRNG Generation** | Replaced modulo bias in random character selection with an unbiased CSPRNG rejection-sampling algorithm over `crypto.getRandomValues()`. |
| **IPC Message Isolation** | Added strict `sender.id` verification and segregated extension internal pages (`popup`, `options`) from untrusted web `content.js` scripts, completely preventing global credential dumps. |
| **Domain Anti-Phishing** | Replaced substring search (`itemHost.includes(hostname)`) with strict hostname and subdomain suffix matching (`callerHost === itemHost \|\| callerHost.endsWith('.' + itemHost)`). |
| **Shadow DOM Encapsulation** | Mounted in-page autofill buttons, badges, and the auto-capture prompt inside a closed Shadow DOM root, isolating them from hostile web page styles and scripts. |
| **CSV Formula Injection Shield** | Exported CSV cells starting with `=`, `+`, `-`, or `@` are safely escaped with a leading single quote, protecting spreadsheets from command injection. |
| **RFC 4180 Resilient CSV Parser** | Implemented a robust state-machine CSV parser supporting multi-line cells, escaped quotes (`""`), and CRLF/LF line breaks. |
| **Secure Clipboard Clearance** | Implemented automatic 15-second clipboard clearing timers for copied passwords and 2FA tokens. |

---

## 🚀 Key Features

### 1. Vault & 2FA Authenticator
- Master password setup and unlock with PBKDF2 (100,000 rounds).
- Built-in 2FA TOTP generator with animated 30-second countdown bar.
- Support for raw Base32 secret keys or `otpauth://totp/...` URIs.
- Quick copy username, password, and 2FA codes with auto-clearing notifications.
- Instant search bar filtering by account title, username, domain, or notes.
- Highlighted domain matches matching the current active browser tab.

### 2. Cryptographic Password Generator
- Customizable password length (8 to 64 characters).
- Character toggles (Uppercase, Lowercase, Numbers, Symbols).
- Unbiased CSPRNG character selection.
- Live entropy calculation (bits) & strength score meter.
- 1-click "Save to Vault" integration.

### 3. In-Page Autofill & Auto-Capture
- Shadow DOM encapsulated floating prompt on form submission.
- Inline input badges for 1-click credential & 2FA population.
- Domain-isolated credential queries.

### 4. Options & Security Audit Dashboard
- Full-screen dashboard (`options/options.html`).
- Vault items management table with 2FA status and instant code generation.
- Security audit breakdown: 2FA coverage rate, weak passwords, and reused credentials.
- Encrypted JSON backup export & import.
- Hardened CSV export & import with formula injection prevention.
- Configurable auto-lock timer (5m, 15m, 30m, 1h, Never).

---

## 📁 Project Structure

```text
CipherVault/
├── manifest.json         # Extension Manifest V3 configuration
├── background.js        # Background service worker (Auto-capture & TOTP alarms)
├── content.js           # Content script for in-page autofill & floating prompts
├── content.css          # Injected autofill styles & modal prompts
├── crypto.js            # Cryptographic engine (AES-256-GCM, PBKDF2, RFC 6238 TOTP)
├── popup/               # Extension popup UI
│   ├── popup.html       # Extension popup HTML markup
│   ├── popup.css        # Popup styling (Glassmorphism & animations)
│   └── popup.js         # Popup UI logic & state management
├── options/             # Extension options & audit dashboard
│   ├── options.html     # Options dashboard HTML markup
│   ├── options.css      # Options dashboard styles
│   └── options.js       # Security dashboard & data management logic
├── icons/               # Extension application icons (16x16, 48x48, 128x128)
└── dev-testbench/       # Isolated Developer Testbench & In-Page Simulator
    ├── index.html       # Developer testbench dashboard & form testbench
    ├── chrome-polyfill.js # Standalone chrome.* mock storage polyfill
    └── README.md        # Dev testbench documentation
```

---

## 🏗️ Architecture & Data Flow

```mermaid
graph TD
    A["Master Password"] -->|PBKDF2 SHA-256 100,000 Rounds| B["256-bit AES-GCM Key"]
    B -->|AES-256-GCM Verification| C["Sentinel Check (authCheck)"]
    C -->|If Valid| D["Decrypt Vault Data"]
    D --> E["In-Memory Vault Cache"]
    
    subgraph Storage_Layer["Encrypted Storage Layer"]
        F["chrome.storage.local"]
        B -->|AES-256-GCM + 12-byte IV| F
    end

    subgraph Auto_Capture["Shadow DOM In-Page Engine"]
        G["Login Form Submission"] -->|Shadow DOM Root| H["Save Password Prompt Modal"]
        H -->|User Approves| F
    end

    subgraph TOTP_Engine["RFC 6238 2FA Authenticator Engine"]
        I["Base32 Secret Key"] -->|Web Crypto HMAC-SHA1| J["Dynamic Truncation"]
        J --> K["Live 6-Digit TOTP Code (30s Cycle)"]
    end
```

---

## 📦 How to Install & Run in Chrome / Edge / Brave

1. **Clone the repository**:
   ```bash
   git clone https://github.com/prakhyat798/CipherVault.git
   cd CipherVault
   ```

2. Open your browser and navigate to:
   - **Chrome**: `chrome://extensions`
   - **Edge**: `edge://extensions`
   - **Brave**: `brave://extensions`
3. Enable the **Developer mode** toggle (top right corner).
4. Click the **Load unpacked** button.
5. Select the project directory (`CipherVault`).
6. Pin the **CipherVault 🛡️** icon to your browser toolbar!

---

## 💻 Developer Testbench & Simulator

For local development and testing outside the Chrome extension runtime:

1. Start a local server:
   ```bash
   python -m http.server 8000
   ```
2. Navigate to:
   ```
   http://localhost:8000/dev-testbench/index.html
   ```
3. Test master password setup, 2FA code generation, the password generator, and simulated form auto-capture.

---

## 🛡️ Cryptographic & Security Specifications

| Specification | Implementation Standard |
| :--- | :--- |
| **Symmetric Cipher** | AES-256-GCM (`SubtleCrypto.encrypt` / `SubtleCrypto.decrypt`) |
| **Key Derivation** | PBKDF2 with SHA-256 (`100,000` iterations) |
| **Master Password Auth** | AES-256-GCM Sentinel Authentication (`authCheck`) |
| **CSPRNG** | `crypto.getRandomValues()` with modulo-bias rejection sampling |
| **2FA Algorithm** | RFC 6238 TOTP (HMAC-SHA1, 30-second cycle) |
| **Base32 Decoder** | RFC 4648 Compliant Base32 Engine |
| **Initialization Vector** | 12-byte cryptographically secure random IV |
| **Salt** | 16-byte cryptographically secure random salt |
| **UI Isolation** | Encapsulated Shadow DOM (`#ciphervault-extension-root`) |

---

## 📄 License

MIT License. Developed for secure personal credential management and security demonstrations.
