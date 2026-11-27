/**
 * CipherVault - Popup Controller
 * Master password unlock, vault rendering, 2FA TOTP, password generator,
 * and auto-fill coordination via background vault cache.
 */

document.addEventListener('DOMContentLoaded', () => {
  const chrome = (typeof window !== 'undefined' && window.chrome?.storage?.local)
    ? window.chrome
    : window.parent !== window && location.origin === document.location.ancestorOrigins?.[0] && window.parent.__cvMockChrome
      ? window.parent.__cvMockChrome
      : {
        storage: {
          local: {
            get(keys, cb) {
              const res = {};
              const list = Array.isArray(keys) ? keys : (typeof keys === 'string' ? [keys] : Object.keys(keys || {}));
              list.forEach((k) => {
                const val = localStorage.getItem('ciphervault_' + k);
                if (val !== null) {
                  try { res[k] = JSON.parse(val); } catch (_) {}
                }
              });
              if (typeof cb === 'function') cb(res);
              return Promise.resolve(res);
            },
            set(items, cb) {
              Object.entries(items || {}).forEach(([k, v]) => {
                try { localStorage.setItem('ciphervault_' + k, JSON.stringify(v)); } catch (_) {}
              });
              if (typeof cb === 'function') cb();
              return Promise.resolve();
            },
            remove(keys, cb) {
              const list = Array.isArray(keys) ? keys : [keys];
              list.forEach((k) => localStorage.removeItem('ciphervault_' + k));
              if (typeof cb === 'function') cb();
              return Promise.resolve();
            },
            clear(cb) {
              Object.keys(localStorage).forEach((k) => {
                if (k.startsWith('ciphervault_')) localStorage.removeItem(k);
              });
              if (typeof cb === 'function') cb();
              return Promise.resolve();
            }
          },
          session: {
            get(keys, cb) {
              const res = {};
              if (typeof cb === 'function') cb(res);
              return Promise.resolve(res);
            },
            set(items, cb) {
              if (typeof cb === 'function') cb();
              return Promise.resolve();
            },
            remove(keys, cb) {
              if (typeof cb === 'function') cb();
              return Promise.resolve();
            }
          }
        },
        runtime: {
          id: 'ciphervault-mock',
          getURL(p) { return p ? `${location.origin}/${p.replace(/^\//, '')}` : location.origin; },
          sendMessage(msg, cb) {
            if (typeof cb === 'function') setTimeout(() => cb({ status: 'ok', isUnlocked: true }), 0);
            return Promise.resolve({ status: 'ok', isUnlocked: true });
          },
          onMessage: { addListener() {}, removeListener() {} }
        },
        tabs: {
          query(opts, cb) {
            if (typeof cb === 'function') cb([{ id: 1, url: window.location.href }]);
          },
          sendMessage(id, msg, cb) {
            if (typeof cb === 'function') cb({ status: 'ok' });
          }
        },
        alarms: {
          create() {},
          clear() {},
          onAlarm: { addListener() {} }
        }
      };

  let activeKey = null;
  let decryptedItems = [];
  let currentDomain = '';
  let totpTickerInterval = null;

  // Views
  const viewSetup   = document.getElementById('view-setup');
  const viewUnlock  = document.getElementById('view-unlock');
  const navTabs     = document.getElementById('nav-tabs');
  const lockBtn     = document.getElementById('lock-btn');
  const openOptionsBtn = document.getElementById('open-options-btn');

  // Setup
  const setupPasswordInput = document.getElementById('setup-password');
  const setupConfirmInput  = document.getElementById('setup-confirm');
  const setupSubmitBtn     = document.getElementById('setup-submit-btn');
  const setupError         = document.getElementById('setup-error');

  // Unlock
  const unlockForm          = document.getElementById('unlock-form');
  const unlockPasswordInput = document.getElementById('unlock-password');
  const unlockError         = document.getElementById('unlock-error');

  // Vault tab
  const vaultTab        = document.getElementById('vault-tab');
  const vaultSearch     = document.getElementById('vault-search');
  const domainBanner    = document.getElementById('domain-match-banner');
  const currentDomainName = document.getElementById('current-domain-name');
  const vaultItemsList  = document.getElementById('vault-items-list');
  const emptyVaultState = document.getElementById('empty-vault-state');

  // Generator tab
  const generatorTab    = document.getElementById('generator-tab');
  const genResult       = document.getElementById('gen-result');
  const genCopyBtn      = document.getElementById('gen-copy-btn');
  const genStrengthBar  = document.getElementById('gen-strength-bar');
  const genStrengthLabel= document.getElementById('gen-strength-label');
  const genEntropyLabel = document.getElementById('gen-entropy-label');
  const genLength       = document.getElementById('gen-length');
  const genLenVal       = document.getElementById('gen-len-val');
  const genUpper        = document.getElementById('gen-upper');
  const genLower        = document.getElementById('gen-lower');
  const genNums         = document.getElementById('gen-nums');
  const genSymbols      = document.getElementById('gen-symbols');
  const genRefreshBtn   = document.getElementById('gen-refresh-btn');
  const genSaveVaultBtn = document.getElementById('gen-save-vault-btn');

  // Add item tab
  const addTab         = document.getElementById('add-tab');
  const addItemForm    = document.getElementById('add-item-form');
  const itemTitle      = document.getElementById('item-title');
  const itemUsername   = document.getElementById('item-username');
  const itemPassword   = document.getElementById('item-password');
  const itemTotp       = document.getElementById('item-totp');
  const itemUrl        = document.getElementById('item-url');
  const itemNotes      = document.getElementById('item-notes');
  const toggleItemPass = document.getElementById('toggle-item-pass');
  const fillGenPass    = document.getElementById('fill-gen-pass');
  const cancelAddBtn   = document.getElementById('cancel-add-btn');

  const toast = document.getElementById('toast');

  initApp();

  // ──────────────────────────────────────────────
  // Initialization
  // ──────────────────────────────────────────────

  async function initApp() {
    setupEventListeners();
    await checkActiveTabDomain();

    chrome.storage.local.get(['vaultMeta', 'encryptedVault'], async (data) => {
      if (!data.vaultMeta) {
        showView('setup');
      } else {
        chrome.runtime.sendMessage({ action: 'GET_LOCK_STATUS' }, async (res) => {
          if (res && res.isUnlocked && window.tempKey) {
            activeKey = window.tempKey;
            await loadAndDecryptVault();
            showView('unlocked');
          } else {
            showView('unlock');
          }
        });
      }
    });
  }

  // ──────────────────────────────────────────────
  // Event Listeners
  // ──────────────────────────────────────────────

  function setupEventListeners() {
    document.querySelectorAll('.nav-tab').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    function clearUnlockedView() {
      stopTotpTicker();
      activeKey = null;
      window.tempKey = null;
      decryptedItems = [];
      vaultItemsList.replaceChildren();
      showView('unlock');
    }

    chrome.runtime.onMessage.addListener(message => {
      if (message.action === 'VAULT_LOCKED' && activeKey) clearUnlockedView();
    });

    lockBtn.addEventListener('click', () => {
      clearUnlockedView();
      chrome.runtime.sendMessage({ action: 'LOCK_VAULT' });
      showToast('Vault Locked');
    });

    openOptionsBtn.addEventListener('click', () => {
      if (chrome.runtime.openOptionsPage) {
        chrome.runtime.openOptionsPage();
      } else {
        window.open(chrome.runtime.getURL('options/options.html'));
      }
    });

    setupSubmitBtn.addEventListener('click', handleMasterSetup);

    unlockForm.addEventListener('submit', (e) => {
      e.preventDefault();
      handleMasterUnlock();
    });

    vaultSearch.addEventListener('input', renderVaultItems);

    genLength.addEventListener('input', () => {
      genLenVal.innerText = genLength.value;
      updateGenerator();
    });
    [genUpper, genLower, genNums, genSymbols].forEach((inp) => inp.addEventListener('change', updateGenerator));
    genRefreshBtn.addEventListener('click', updateGenerator);
    genCopyBtn.addEventListener('click', () => copyToClipboard(genResult.value, 'Generated Password Copied'));
    genSaveVaultBtn.addEventListener('click', () => {
      itemPassword.value = genResult.value;
      switchTab('add-tab');
    });

    toggleItemPass.addEventListener('click', () => {
      const isPass = itemPassword.type === 'password';
      itemPassword.type = isPass ? 'text' : 'password';
      toggleItemPass.innerText = isPass ? 'Hide' : 'Show';
    });

    fillGenPass.addEventListener('click', () => {
      const pass = CryptoEngine.generatePassword({ length: 18 });
      itemPassword.value = pass;
      itemPassword.type = 'text';
      toggleItemPass.innerText = 'Hide';
      showToast('Strong password generated!');
    });

    cancelAddBtn.addEventListener('click', () => switchTab('vault-tab'));
    addItemForm.addEventListener('submit', handleSaveItem);
  }

  // ──────────────────────────────────────────────
  // Master Password Setup
  // ──────────────────────────────────────────────

  async function handleMasterSetup() {
    setupError.innerText = '';
    const pass = setupPasswordInput.value;
    const confirm = setupConfirmInput.value;

    if (!pass || pass.length < 8) {
      setupError.innerText = 'Master password must be at least 8 characters.';
      return;
    }
    if (pass !== confirm) {
      setupError.innerText = 'Passwords do not match.';
      return;
    }

    try {
      const salt       = CryptoEngine.getRandomBytes(CryptoEngine.SALT_BYTE_LENGTH);
      const saltBase64 = CryptoEngine.bytesToBase64(salt);

      activeKey      = await CryptoEngine.deriveKey(pass, salt);
      window.tempKey = activeKey;

      const authCheck = await CryptoEngine.createAuthCheck(activeKey);
      const encrypted = await CryptoEngine.encrypt(JSON.stringify([]), activeKey);

      await chrome.storage.local.set({
        vaultMeta: { salt: saltBase64, authCheck, created: Date.now() },
        encryptedVault: encrypted
      });

      await chrome.runtime.sendMessage({ action: 'UNLOCK_SUCCESS' });
      decryptedItems = [];
      await cacheVaultForAutofill();
      showView('unlocked');
      showToast('Vault Initialized');
    } catch (err) {
      console.error(err);
      setupError.innerText = 'Error initializing vault.';
    }
  }

  // ──────────────────────────────────────────────
  // Master Password Unlock
  // ──────────────────────────────────────────────

  async function handleMasterUnlock() {
    unlockError.innerText = '';
    const pass = unlockPasswordInput.value;
    if (!pass) { unlockError.innerText = 'Enter master password.'; return; }

    try {
      const data = await chrome.storage.local.get(['vaultMeta', 'encryptedVault']);
      const meta = data.vaultMeta;
      if (!meta) { showView('setup'); return; }

      const salt = CryptoEngine.base64ToBytes(meta.salt);
      activeKey  = await CryptoEngine.deriveKey(pass, salt);

      let isValid = false;
      if (meta.authCheck) {
        isValid = await CryptoEngine.verifyKey(meta.authCheck, activeKey);
      } else if (meta.hash) {
        // Legacy vault fallback: check hash and immediately upgrade schema
        const computedHash = await CryptoEngine.hashPassword(pass, salt);
        if (computedHash === meta.hash) {
          isValid = true;
          const authCheck = await CryptoEngine.createAuthCheck(activeKey);
          const updatedMeta = { ...meta, authCheck };
          delete updatedMeta.hash;
          await chrome.storage.local.set({ vaultMeta: updatedMeta });
        }
      }

      if (!isValid) {
        activeKey = null;
        unlockError.innerText = 'Incorrect Master Password.';
        return;
      }

      window.tempKey = activeKey;

      await loadAndDecryptVault(data.encryptedVault);
      await chrome.runtime.sendMessage({ action: 'UNLOCK_SUCCESS' });
      showView('unlocked');
      showToast('Vault Unlocked');
    } catch (err) {
      console.error(err);
      unlockError.innerText = 'Failed to decrypt vault data.';
    }
  }

  // ──────────────────────────────────────────────
  // Vault Data
  // ──────────────────────────────────────────────

  async function loadAndDecryptVault(storedEncryptedData) {
    try {
      let encData = storedEncryptedData;

      if (!encData) {
        const res = await chrome.storage.local.get(['encryptedVault', 'autoCapturedItems']);
        encData = res.encryptedVault;

        // One-time migration of any legacy plaintext captured items
        if (res.autoCapturedItems && Array.isArray(res.autoCapturedItems) && res.autoCapturedItems.length > 0) {
          decryptedItems = [...res.autoCapturedItems];
          await chrome.storage.local.remove('autoCapturedItems');
        }
      }

      if (encData && encData.ciphertext && encData.iv) {
        const jsonStr    = await CryptoEngine.decrypt(encData.ciphertext, encData.iv, activeKey);
        const vaultItems = JSON.parse(jsonStr);
        const existingIds = new Set(decryptedItems.map(i => i.id));
        vaultItems.forEach(i => { if (!existingIds.has(i.id)) decryptedItems.push(i); });
      }

      // Merge any pending captured items from background session
      chrome.runtime.sendMessage({ action: 'GET_PENDING_CAPTURED_ITEMS' }, async (res) => {
        if (res?.status === 'ok' && Array.isArray(res.items) && res.items.length > 0) {
          const existingIds = new Set(decryptedItems.map(i => i.id));
          let hasNew = false;
          res.items.forEach(i => {
            if (!existingIds.has(i.id)) {
              decryptedItems.unshift(i);
              hasNew = true;
            }
          });
          if (hasNew) {
            if (!await saveVaultData()) return;
            chrome.runtime.sendMessage({ action: 'ACK_PENDING_CAPTURED_ITEMS', ids: res.items.map(item => item.id) }).catch(() => {});
            renderVaultItems();
          }
        }
      });

    } catch (err) {
      console.error('Decryption failed:', err);
    }

    // Push decrypted items to background so content script can autofill
    await cacheVaultForAutofill();
    renderVaultItems();
  }

  async function saveVaultData() {
    if (!activeKey) return;
    try {
      const encrypted = await CryptoEngine.encrypt(JSON.stringify(decryptedItems), activeKey);
      await chrome.storage.local.set({ encryptedVault: encrypted });
      // Keep background cache in sync
      await cacheVaultForAutofill();
      return true;
    } catch (err) {
      console.error('Save failed:', err);
      showToast('Failed to save vault!');
    }
  }

  /**
   * Sends decrypted items to background service worker for autofill.
   * Background never stores passwords to disk — only in memory, cleared on lock.
   */
  function cacheVaultForAutofill() {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(
        { action: 'CACHE_VAULT_FOR_AUTOFILL', items: decryptedItems },
        () => resolve()
      );
    });
  }

  // ──────────────────────────────────────────────
  // View Management
  // ──────────────────────────────────────────────

  function showView(viewName) {
    viewSetup.style.display    = 'none';
    viewUnlock.style.display   = 'none';
    vaultTab.style.display     = 'none';
    generatorTab.style.display = 'none';
    addTab.style.display       = 'none';
    navTabs.style.display      = 'none';
    lockBtn.style.display      = 'none';

    if (viewName === 'setup') {
      viewSetup.style.display = 'block';
    } else if (viewName === 'unlock') {
      viewUnlock.style.display = 'block';
      unlockPasswordInput.value = '';
      unlockPasswordInput.focus();
    } else if (viewName === 'unlocked') {
      navTabs.style.display = 'flex';
      lockBtn.style.display = 'flex';
      switchTab('vault-tab');
      updateGenerator();
    }
  }

  function switchTab(tabId) {
    document.querySelectorAll('.nav-tab').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach(p => (p.style.display = 'none'));

    const activeBtn = document.querySelector(`.nav-tab[data-tab="${tabId}"]`);
    if (activeBtn) activeBtn.classList.add('active');

    const targetPanel = document.getElementById(tabId);
    if (targetPanel) targetPanel.style.display = 'block';

    if (tabId === 'vault-tab') renderVaultItems();
    else if (tabId === 'add-tab' && currentDomain && !itemUrl.value) {
      itemUrl.value = 'https://' + currentDomain;
    }
  }

  async function checkActiveTabDomain() {
    return new Promise((resolve) => {
      if (chrome.tabs && chrome.tabs.query) {
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
          if (tabs[0]?.url) {
            try {
              const urlObj = new URL(tabs[0].url);
              if (urlObj.protocol.startsWith('http')) {
                currentDomain = urlObj.hostname.replace(/^www\./, '');
              }
            } catch (e) {}
          }
          resolve(currentDomain);
        });
      } else {
        resolve('');
      }
    });
  }

  // ──────────────────────────────────────────────
  // Vault Rendering
  // ──────────────────────────────────────────────

  async function renderVaultItems() {
    stopTotpTicker();
    const query = vaultSearch.value.toLowerCase().trim();
    vaultItemsList.innerHTML = '';

    if (currentDomain) {
      domainBanner.style.display = 'flex';
      currentDomainName.innerText = currentDomain;
    } else {
      domainBanner.style.display = 'none';
    }

    let filtered = decryptedItems.filter((item) => {
      return (
        (item.title || '').toLowerCase().includes(query) ||
        item.username.toLowerCase().includes(query) ||
        (item.url  ? item.url.toLowerCase().includes(query)  : false) ||
        (item.totp ? item.totp.toLowerCase().includes(query) : false)
      );
    });

    if (currentDomain) {
      filtered.sort((a, b) => {
        const aMatch = a.url && a.url.toLowerCase().includes(currentDomain);
        const bMatch = b.url && b.url.toLowerCase().includes(currentDomain);
        if (aMatch && !bMatch) return -1;
        if (!aMatch && bMatch) return 1;
        return 0;
      });
    }

    if (filtered.length === 0) { emptyVaultState.style.display = 'block'; return; }
    emptyVaultState.style.display = 'none';

    for (const item of filtered) {
      const isDomainMatch = currentDomain && item.url && item.url.toLowerCase().includes(currentDomain);
      const card = document.createElement('div');
      card.className = `vault-item-card ${isDomainMatch ? 'domain-highlight' : ''}`;
      card.dataset.itemId = item.id;

      let totpHtml = '';
      if (item.totp) {
        const totpData = await CryptoEngine.generateTOTP(item.totp);
        if (totpData) {
          const fmt = totpData.code.substring(0, 3) + ' ' + totpData.code.substring(3);
          const pct = (totpData.remainingSeconds / 30) * 100;
          totpHtml = `
            <div class="totp-box" data-totp-secret="${escapeHtml(item.totp)}">
              <div class="totp-left">
                <span class="totp-badge-label">2FA OTP</span>
                <span class="totp-digits">${fmt}</span>
                <div class="totp-timer-bar-wrap">
                  <div class="totp-timer-fill" style="width:${pct}%;"></div>
                </div>
              </div>
              <button class="action-chip copy-totp-btn" title="Copy 2FA Code">Copy 2FA</button>
            </div>`;
        }
      }

      card.innerHTML = `
        <div class="item-main-row">
          <div class="item-info">
            <div class="item-header-title">${escapeHtml(item.title)} ${isDomainMatch ? '🎯' : ''}</div>
            <div class="item-subtext">${escapeHtml(item.username)}</div>
          </div>
          <div class="item-actions">
            <button class="action-chip copy-user-btn" title="Copy Username">User</button>
            <button class="action-chip copy-pass-btn" title="Copy Password">Pass</button>
            <button class="action-chip fill-btn" title="Auto-fill form">Fill</button>
          </div>
        </div>
        ${totpHtml}`;

      card.querySelector('.copy-user-btn').onclick = () => copyToClipboard(item.username, 'Username Copied');
      card.querySelector('.copy-pass-btn').onclick = () => copyToClipboard(item.password, 'Password Copied');

      const copyTotpBtn = card.querySelector('.copy-totp-btn');
      if (copyTotpBtn) {
        copyTotpBtn.onclick = async () => {
          const t = await CryptoEngine.generateTOTP(item.totp);
          if (t) copyToClipboard(t.code, '2FA Code Copied: ' + t.code);
        };
      }

      card.querySelector('.fill-btn').onclick = async () => {
        let totpCode = '';
        if (item.totp) {
          const t = await CryptoEngine.generateTOTP(item.totp);
          if (t) totpCode = t.code;
        }
        if (chrome.tabs && chrome.tabs.query) {
          chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (tabs[0]?.id) {
              chrome.tabs.sendMessage(tabs[0].id, {
                action: 'TRIGGER_AUTOFILL_PROMPT',
                credentials: { username: item.username, password: item.password, totp: totpCode }
              });
              showToast('Filled credentials!');
            }
          });
        }
      };

      vaultItemsList.appendChild(card);
    }

    startTotpTicker();
  }

  function startTotpTicker() {
    stopTotpTicker();
    totpTickerInterval = setInterval(async () => {
      for (const box of document.querySelectorAll('.totp-box')) {
        const secret = box.dataset.totpSecret;
        if (!secret) continue;
        const res = await CryptoEngine.generateTOTP(secret);
        if (!res) continue;
        const digitsEl = box.querySelector('.totp-digits');
        const fillEl   = box.querySelector('.totp-timer-fill');
        if (digitsEl) digitsEl.innerText = res.code.substring(0, 3) + ' ' + res.code.substring(3);
        if (fillEl) {
          fillEl.style.width = (res.remainingSeconds / 30) * 100 + '%';
          fillEl.style.backgroundColor = res.remainingSeconds <= 5 ? '#ef4444' : '#06b6d4';
        }
      }
    }, 1000);
  }

  function stopTotpTicker() {
    if (totpTickerInterval) { clearInterval(totpTickerInterval); totpTickerInterval = null; }
  }

  // ──────────────────────────────────────────────
  // Save Item
  // ──────────────────────────────────────────────

  async function handleSaveItem(e) {
    e.preventDefault();
    const title    = itemTitle.value.trim();
    const username = itemUsername.value.trim();
    const password = itemPassword.value;
    const totp     = itemTotp.value.trim();
    const url      = itemUrl.value.trim();
    const notes    = itemNotes.value.trim();

    if (!title || !username || !password) { showToast('Please complete required fields'); return; }

    const newItem = {
      id: Date.now().toString(36) + Math.random().toString(36).substr(2, 5),
      title, username, password, totp, url, notes,
      updatedAt: Date.now()
    };

    decryptedItems.unshift(newItem);
    await saveVaultData();

    addItemForm.reset();
    itemPassword.type = 'password';
    toggleItemPass.innerText = 'Show';
    showToast('Credential Saved!');
    switchTab('vault-tab');
  }

  // ──────────────────────────────────────────────
  // Generator
  // ──────────────────────────────────────────────

  function updateGenerator() {
    const opts = {
      length:    parseInt(genLength.value, 10),
      uppercase: genUpper.checked,
      lowercase: genLower.checked,
      numbers:   genNums.checked,
      symbols:   genSymbols.checked
    };
    const pass    = CryptoEngine.generatePassword(opts);
    genResult.value = pass;
    const evalRes = CryptoEngine.evaluateStrength(pass);
    genStrengthBar.style.width           = evalRes.score + '%';
    genStrengthBar.style.backgroundColor = evalRes.color;
    genStrengthLabel.innerText           = 'Strength: ' + evalRes.label;
    genStrengthLabel.style.color         = evalRes.color;
    genEntropyLabel.innerText            = evalRes.entropy + ' bits entropy';
  }

  // ──────────────────────────────────────────────
  // Utilities
  // ──────────────────────────────────────────────

  let activeClipboardTimeout = null;

  async function copyToClipboard(text, msg) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      chrome.storage.local.get(['vaultSettings'], (res) => {
        const secs = res.vaultSettings?.clipboardClearSeconds ?? 30;
        if (secs > 0) {
          showToast(`${msg || 'Copied'} (auto-clears in ${secs}s)`);
          if (activeClipboardTimeout) clearTimeout(activeClipboardTimeout);
          activeClipboardTimeout = setTimeout(async () => {
            try {
              const currentText = await navigator.clipboard.readText();
              if (currentText === text) {
                await navigator.clipboard.writeText('');
                showToast('Clipboard cleared for security');
              }
            } catch (_) {
              try { await navigator.clipboard.writeText(''); } catch (__) {}
            }
          }, secs * 1000);
        } else {
          showToast(msg || 'Copied');
        }
      });
    } catch (err) {
      console.error('Clipboard write error:', err);
      showToast('Failed to copy to clipboard');
    }
  }

  function showToast(msg) {
    toast.innerText = msg;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2200);
  }

  function escapeHtml(str) {
    return (str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }
});
