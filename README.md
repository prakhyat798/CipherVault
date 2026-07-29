# CipherVault 🛡️ - Password Container, 2FA Authenticator & Google SSO Extension

![Manifest V3](https://img.shields.io/badge/Manifest-V3-blue?style=for-the-badge&logo=googlechrome)
![Security](https://img.shields.io/badge/Security-AES--256--GCM-green?style=for-the-badge&logo=bitwarden)
![2FA Authenticator](https://img.shields.io/badge/2FA-RFC%206238%20TOTP-orange?style=for-the-badge&logo=authy)
![License](https://img.shields.io/badge/License-MIT-purple?style=for-the-badge)

**CipherVault** is a zero-knowledge, high-security **Manifest V3 browser extension** engineered with native browser cryptography (**Web Crypto API**). It encrypts credentials and **2FA Authenticator secret keys** client-side using **AES-256-GCM** and key derivation via **PBKDF2 (SHA-256, 100,000 iterations)** or **Google OAuth SSO**.

---

## 🌟 Technical Highlights

- **Automatic Password Capture ("Save Password?")**: Automatically intercepts form submissions on web pages, extracts filled credentials, and displays a glassmorphic prompt: *"Save Password to CipherVault?"*.
- **Google OAuth SSO Single Sign-On**: One-click Google login (`chrome.identity` / Google SSO) automatically links your profile identity, derives your AES encryption key, and auto-unlocks your vault seamlessly.
- **Built-in 2FA TOTP Authenticator**: Google Authenticator & Microsoft Authenticator compatible (RFC 6238). Generates ticking 6-digit TOTP codes every 30 seconds using Web Crypto HMAC-SHA1.
- **Zero-Knowledge Client-Side Encryption**: Raw passwords & 2FA secret keys never touch storage unencrypted.
- **Manifest V3 Compliance**: Built with modern service workers (`background.js`), background alarm timers, and context menus.
- **Domain Auto-Matching & In-Page Autofill**: Content script (`content.js`) injects interactive quick-fill badges into password and 2FA input fields (`autocomplete="one-time-code"`).
- **Real-Time Security Health & 2FA Audit**: Automated calculation of vault health score (0-100%), 2FA adoption rate, weak password detection, cross-site password reuse warnings, and password aging alerts.

---

## 🚀 Key Features

1. **Auto-Capture & Single Sign-On**:
   - Automatic "Save Password to CipherVault?" top-right floating prompt modal when logging into web accounts.
   - Google Single Sign-On (SSO) profile avatar & auto-sync pill.

2. **Vault & 2FA Authenticator**:
   - Master password setup or Google SSO unlock.
   - Built-in 2FA TOTP generator with animated 30-second countdown bar.
   - Support for raw Base32 secret keys or `otpauth://totp/...` URIs.
   - Quick copy username, password, and 2FA codes with auto-clearing toast notifications.
   - Search bar filtering by account title, username, 2FA key, domain, or notes.
   - Domain highlight matching current active browser tab.

3. **Cryptographic Password Generator**:
   - Customizable password length (8 to 64 characters).
   - Character toggles (Uppercase, Lowercase, Numbers, Symbols).
   - Live entropy calculation (bits) & strength score meter.
   - Fast "Save to Vault" integration.

4. **Options & Security Audit Dashboard**:
   - Full-screen dashboard (`options/options.html`).
   - Detailed vault item table with 2FA status column and quick 2FA code copy.
   - 2FA adoption rate tracking and 1-click 2FA configuration.
   - Encrypted `.json` backup file export and import.
   - Configurable auto-lock timer (5m, 15m, 30m, 1h, Never).
   - Re-encrypt vault on Master Password change.

---

## 📁 Project Structure

```text
CipherVault/
├── manifest.json         # Extension Manifest V3 configuration
├── background.js        # Background service worker (Auto-capture & TOTP alarms)
├── content.js           # Content script for in-page autofill & floating prompts
├── content.css          # Injected autofill styles & modal prompts
├── crypto.js            # Cryptographic engine (AES-256-GCM, PBKDF2, RFC 6238 TOTP)
├── index.html           # Standalone Live Web Demo & Browser Testbench
├── popup/               # Extension popup UI
│   ├── popup.html       # Extension popup HTML markup
│   ├── popup.css        # Popup styling (Glassmorphism & animations)
│   └── popup.js         # Popup UI logic & state management
├── options/             # Extension options & audit dashboard
│   ├── options.html     # Options dashboard HTML markup
│   ├── options.css      # Options dashboard styles
│   └── options.js       # Security dashboard & data management logic
└── icons/               # Extension application icons (16x16, 48x48, 128x128)
```

---

## 🏗️ Architecture & Data Flow

```mermaid
graph TD
    A["User Input or Google SSO"] -->|PBKDF2 SHA-256 / Google SSO Key| B["256-bit AES-GCM Key"]
    B -->|AES-256-GCM + 12-byte IV| C["Encrypted Vault JSON (Passwords + 2FA Keys)"]
    C -->|Persisted Local Storage| D["chrome.storage.local"]
    
    subgraph Auto-Capture Engine
        E["Web Page Login Form Submit"] -->|Intercepted by content.js| F["Floating 'Save Password?' Prompt"]
        F -->|User Clicks Save| D
    end

    subgraph TOTP_Engine["2FA Authenticator Engine - RFC 6238"]
        G["Base32 Secret Key"] -->|Web Crypto HMAC-SHA1| H["Dynamic Truncation"]
        H --> I["Live 6-Digit TOTP Code (30s Ticker)"]
    end
```

---

## 📦 How to Install & Test in Chrome / Edge / Brave

1. **Clone the repository**:
   ```bash
   git clone https://github.com/YOUR_USERNAME/CipherVault.git
   cd CipherVault
   ```

2. Open your browser and navigate to:
   - **Chrome**: `chrome://extensions`
   - **Edge**: `edge://extensions`
   - **Brave**: `brave://extensions`
3. Enable **Developer mode** toggle (top right corner).
4. Click **Load unpacked** button.
5. Select the project directory (`CipherVault`).
6. Pin the **CipherVault** extension icon to your browser toolbar!

---

## 💻 Live Web Demo & Testbench

You can also run and preview the extension UI directly in any web browser without installing the extension!

Simply open `index.html` in your browser to test:
- The popup interface with live Google SSO sign-in.
- Intercepting form submissions & testing the floating "Save Password?" modal.
- Live 2FA TOTP code generation & auto-filling.
- The full security & 2FA options dashboard.

---

## 🛡️ Security Specifications

| Spec | Implementation |
| :--- | :--- |
| **Symmetric Cipher** | AES-256-GCM (`SubtleCrypto.encrypt`) |
| **Key Derivation** | PBKDF2 SHA-256 (`100,000` iterations) / Google SSO |
| **2FA Algorithm** | RFC 6238 TOTP (HMAC-SHA1, 30s period) |
| **Base32 Decoder** | RFC 4648 Compliant Base32 Engine |
| **Initialization Vector** | 12-byte cryptographically secure random (`getRandomValues`) |
| **Salt** | 16-byte cryptographically secure random |
| **Master Pass Validation** | Salted SHA-256 hash comparison |

---

## 📄 License

MIT License - Open Source for learning and portfolio usage.
