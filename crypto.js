/**
 * CipherVault - Web Crypto API Security Engine
 * Encrypts and decrypts vault data client-side using AES-256-GCM and PBKDF2 key derivation.
 * Includes RFC 6238 2FA TOTP Authenticator Engine (Google / Microsoft Authenticator compatible).
 * Includes Google OAuth Single Sign-On (SSO) key derivation engine.
 */

const CryptoEngine = {
  // PBKDF2 Configuration
  PBKDF2_ITERATIONS: 100000,
  KEY_LEN: 256,
  SALT_BYTE_LENGTH: 16,
  IV_BYTE_LENGTH: 12,

  /**
   * Generates cryptographically secure random bytes
   */
  getRandomBytes(length) {
    const bytes = new Uint8Array(length);
    globalThis.crypto.getRandomValues(bytes);
    return bytes;
  },

  /**
   * Converts Uint8Array to Base64 String
   */
  bytesToBase64(bytes) {
    let binary = '';
    const len = bytes.byteLength;
    for (let i = 0; i < len; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return globalThis.btoa(binary);
  },

  /**
   * Converts Base64 String to Uint8Array
   */
  base64ToBytes(base64) {
    const binary = globalThis.atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  },

  /**
   * Derives an AES-GCM CryptoKey from a master password string using PBKDF2
   */
  async deriveKey(masterPassword, salt) {
    const encoder = new TextEncoder();
    const passwordBuffer = encoder.encode(masterPassword);

    const baseKey = await globalThis.crypto.subtle.importKey(
      'raw',
      passwordBuffer,
      'PBKDF2',
      false,
      ['deriveKey']
    );

    return globalThis.crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt,
        iterations: this.PBKDF2_ITERATIONS,
        hash: 'SHA-256'
      },
      baseKey,
      {
        name: 'AES-GCM',
        length: this.KEY_LEN
      },
      false,
      ['encrypt', 'decrypt']
    );
  },

  AUTH_SENTINEL: 'CIPHERVAULT_KEY_VALID_V1',

  /**
   * Generates a cryptographically secure unbiased random integer in [0, max - 1]
   */
  getRandomInt(max) {
    if (max <= 0) return 0;
    const maxUint32 = 0xFFFFFFFF;
    const limit = maxUint32 - (maxUint32 % max);
    const buffer = new Uint32Array(1);
    do {
      globalThis.crypto.getRandomValues(buffer);
    } while (buffer[0] >= limit);
    return buffer[0] % max;
  },

  /**
   * Generates an AES-GCM authentication verification token (sentinel)
   */
  async createAuthCheck(cryptoKey) {
    return this.encrypt(this.AUTH_SENTINEL, cryptoKey);
  },

  /**
   * Verifies an AES-GCM CryptoKey against the stored authCheck sentinel
   */
  async verifyKey(authCheck, cryptoKey) {
    if (!authCheck || !authCheck.ciphertext || !authCheck.iv) return false;
    try {
      const decrypted = await this.decrypt(authCheck.ciphertext, authCheck.iv, cryptoKey);
      return decrypted === this.AUTH_SENTINEL;
    } catch (err) {
      return false;
    }
  },

  /**
   * Creates a SHA-256 hash string for legacy master password verification (with salt).
   * Maintained for backward-compatible migration of legacy vaults.
   */
  async hashPassword(password, salt) {
    const encoder = new TextEncoder();
    const data = new Uint8Array([...encoder.encode(password), ...salt]);
    const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', data);
    return this.bytesToBase64(new Uint8Array(hashBuffer));
  },

  /**
   * Encrypts plaintext string using AES-256-GCM
   */
  async encrypt(text, cryptoKey) {
    const encoder = new TextEncoder();
    const data = encoder.encode(text);
    const iv = this.getRandomBytes(this.IV_BYTE_LENGTH);

    const encryptedBuffer = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: iv
      },
      cryptoKey,
      data
    );

    return {
      ciphertext: this.bytesToBase64(new Uint8Array(encryptedBuffer)),
      iv: this.bytesToBase64(iv)
    };
  },

  /**
   * Decrypts AES-256-GCM ciphertext
   */
  async decrypt(ciphertextBase64, ivBase64, cryptoKey) {
    const ciphertext = this.base64ToBytes(ciphertextBase64);
    const iv = this.base64ToBytes(ivBase64);

    const decryptedBuffer = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: iv
      },
      cryptoKey,
      ciphertext
    );

    const decoder = new TextDecoder();
    return decoder.decode(decryptedBuffer);
  },

  /**
   * Converts RFC 4648 Base32 Secret String to Uint8Array
   */
  base32ToBytes(base32Str) {
    const base32chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let cleanStr = base32Str.toUpperCase().replace(/[\s=\-]/g, '');
    
    if (cleanStr.includes('SECRET=')) {
      const match = cleanStr.match(/SECRET=([A-Z2-7]+)/);
      if (match) cleanStr = match[1];
    }

    let bits = '';
    for (let i = 0; i < cleanStr.length; i++) {
      const val = base32chars.indexOf(cleanStr.charAt(i));
      if (val < 0) continue;
      bits += val.toString(2).padStart(5, '0');
    }

    const bytes = new Uint8Array(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(bits.substr(i * 8, 8), 2);
    }
    return bytes;
  },

  /**
   * Generates RFC 6238 Time-based One-Time Password (TOTP)
   */
  async generateTOTP(secret, timeMs = Date.now()) {
    if (!secret) return null;

    try {
      const keyBytes = this.base32ToBytes(secret);
      if (keyBytes.length === 0) return null;

      const seconds = Math.floor(timeMs / 1000);
      const period = 30;
      const counter = Math.floor(seconds / period);
      const remainingSeconds = period - (seconds % period);

      const buffer = new ArrayBuffer(8);
      const view = new DataView(buffer);
      view.setUint32(4, counter, false);

      const hmacKey = await globalThis.crypto.subtle.importKey(
        'raw',
        keyBytes,
        { name: 'HMAC', hash: { name: 'SHA-1' } },
        false,
        ['sign']
      );

      const signature = await globalThis.crypto.subtle.sign('HMAC', hmacKey, buffer);
      const signatureBytes = new Uint8Array(signature);

      const offset = signatureBytes[signatureBytes.length - 1] & 0xf;
      const binaryCode =
        ((signatureBytes[offset] & 0x7f) << 24) |
        ((signatureBytes[offset + 1] & 0xff) << 16) |
        ((signatureBytes[offset + 2] & 0xff) << 8) |
        (signatureBytes[offset + 3] & 0xff);

      const otp = (binaryCode % 1000000).toString().padStart(6, '0');

      return {
        code: otp,
        remainingSeconds
      };
    } catch (err) {
      console.error('TOTP generation error:', err);
      return null;
    }
  },

  /**
   * Cryptographically secure password generator
   */
  generatePassword(options = {}) {
    const {
      length = 16,
      uppercase = true,
      lowercase = true,
      numbers = true,
      symbols = true,
      excludeAmbiguous = true
    } = options;

    let upperChars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    let lowerChars = 'abcdefghijklmnopqrstuvwxyz';
    let numberChars = '0123456789';
    let symbolChars = '!@#$%^&*()_+-=[]{}|;:,.<>?';

    if (excludeAmbiguous) {
      upperChars = upperChars.replace(/[OI]/g, '');
      lowerChars = lowerChars.replace(/[l]/g, '');
      numberChars = numberChars.replace(/[01]/g, '');
      symbolChars = symbolChars.replace(/[/\\|`~]/g, '');
    }

    let pool = '';
    const mandatory = [];

    if (uppercase) {
      pool += upperChars;
      mandatory.push(upperChars[this.getRandomInt(upperChars.length)]);
    }
    if (lowercase) {
      pool += lowerChars;
      mandatory.push(lowerChars[this.getRandomInt(lowerChars.length)]);
    }
    if (numbers) {
      pool += numberChars;
      mandatory.push(numberChars[this.getRandomInt(numberChars.length)]);
    }
    if (symbols) {
      pool += symbolChars;
      mandatory.push(symbolChars[this.getRandomInt(symbolChars.length)]);
    }

    if (!pool) pool = lowerChars + numberChars;

    const result = [];

    for (let i = 0; i < mandatory.length && i < length; i++) {
      result.push(mandatory[i]);
    }

    for (let i = result.length; i < length; i++) {
      result.push(pool[this.getRandomInt(pool.length)]);
    }

    for (let i = result.length - 1; i > 0; i--) {
      const j = this.getRandomInt(i + 1);
      const temp = result[i];
      result[i] = result[j];
      result[j] = temp;
    }

    return result.join('');
  },

  /**
   * Calculates password strength score, entropy in bits, and detailed feedback
   */
  evaluateStrength(password) {
    if (!password) {
      return { score: 0, label: 'Empty', entropy: 0, color: '#6b7280', warnings: [] };
    }

    let poolSize = 0;
    if (/[a-z]/.test(password)) poolSize += 26;
    if (/[A-Z]/.test(password)) poolSize += 26;
    if (/[0-9]/.test(password)) poolSize += 10;
    if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

    const entropy = Math.round(password.length * Math.log2(poolSize || 1));
    const warnings = [];

    if (password.length < 10) warnings.push('Too short (minimum 12 chars recommended)');
    if (!/[A-Z]/.test(password)) warnings.push('Add uppercase letters');
    if (!/[0-9]/.test(password)) warnings.push('Add numbers');
    if (!/[^a-zA-Z0-9]/.test(password)) warnings.push('Add special symbols');
    if (/(.)\1{2,}/.test(password)) warnings.push('Avoid repeating characters');

    let score = 0;
    if (entropy < 28) score = 20;
    else if (entropy < 40) score = 40;
    else if (entropy < 60) score = 65;
    else if (entropy < 80) score = 85;
    else score = 100;

    let label = 'Very Weak';
    let color = '#ef4444';

    if (score >= 85) {
      label = 'Unbreakable';
      color = '#10b981';
    } else if (score >= 65) {
      label = 'Strong';
      color = '#3b82f6';
    } else if (score >= 40) {
      label = 'Fair';
      color = '#f59e0b';
    } else if (score >= 20) {
      label = 'Weak';
      color = '#f97316';
    }

    return {
      score,
      label,
      entropy,
      color,
      warnings
    };
  }
};

if (typeof module !== 'undefined' && module.exports) {
  module.exports = CryptoEngine;
}
globalThis.CryptoEngine = CryptoEngine;
