/**
 * CipherVault - Options & Security Audit Dashboard Controller
 * master password management, import/export, and 2FA security audit.
 */

document.addEventListener('DOMContentLoaded', () => {
  const chrome = (typeof window !== 'undefined' && window.chrome?.storage?.local)
    ? window.chrome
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
  let decryptedVault = [];

  // Sidebar Menu Navigation
  const menuItems = document.querySelectorAll('.menu-item');
  const tabContents = document.querySelectorAll('.tab-content');
  const pageTitle = document.getElementById('page-title');
  const pageSubtitle = document.getElementById('page-subtitle');

  // Lock Overlay
  const lockOverlay = document.getElementById('dashboard-lock-overlay');
  const dashUnlockForm = document.getElementById('dash-unlock-form');
  const dashUnlockPass = document.getElementById('dash-unlock-pass');
  const dashUnlockErr = document.getElementById('dash-unlock-err');
  const lockDashboardBtn = document.getElementById('lock-dashboard-btn');
  const sidebarLockText = document.getElementById('sidebar-lock-text');

  // Vault Table Elements
  const optionsSearch = document.getElementById('options-search');
  const totalCount = document.getElementById('total-count');
  const vaultTableBody = document.getElementById('vault-table-body');
  const optionsEmptyState = document.getElementById('options-empty-state');

  // Audit Elements
  const auditScoreNum = document.getElementById('audit-score-num');
  const auditScoreLabel = document.getElementById('audit-score-label');
  const auditScoreFill = document.getElementById('audit-score-fill');
  const metric2FA = document.getElementById('metric-2fa');
  const metricWeak = document.getElementById('metric-weak');
  const metricReused = document.getElementById('metric-reused');
  const auditIssuesList = document.getElementById('audit-issues-list');

  // Import / Export Elements
  const exportEncryptedBtn = document.getElementById('export-encrypted-btn');
  const exportPlaintextBtn = document.getElementById('export-plaintext-btn');
  const importFileInput = document.getElementById('import-file-input');
  const triggerFileBtn = document.getElementById('trigger-file-btn');
  const fileNameDisplay = document.getElementById('file-name-display');
  const importSubmitBtn = document.getElementById('import-submit-btn');

  // Settings Elements
  const settingAutolock = document.getElementById('setting-autolock');
  const changeMasterForm = document.getElementById('change-master-form');
  const changeCurrPass = document.getElementById('change-curr-pass');
  const changeNewPass = document.getElementById('change-new-pass');
  const changePassMsg = document.getElementById('change-pass-msg');
  const purgeVaultBtn = document.getElementById('purge-vault-btn');

  const exportCsvBtn = document.getElementById('export-csv-btn');

  const toast = document.getElementById('options-toast');

  initOptions();

  // ──────────────────────────────────────────────
  // Initialization
  // ──────────────────────────────────────────────

  async function initOptions() {
    setupNavigation();
    setupEventListeners();

    if (window.tempKey) {
      activeKey = window.tempKey;
      await loadVaultData();
      hideLockOverlay();
    } else {
      chrome.runtime.sendMessage({ action: 'GET_LOCK_STATUS' }, async (res) => {
        if (res && res.isUnlocked && window.tempKey) {
          activeKey = window.tempKey;
          await loadVaultData();
          hideLockOverlay();
        } else {
          showLockOverlay();
        }
      });
    }
  }

  // ──────────────────────────────────────────────
  // Navigation
  // ──────────────────────────────────────────────

  function setupNavigation() {
    menuItems.forEach((btn) => {
      btn.addEventListener('click', () => {
        const targetTab = btn.dataset.tab;
        menuItems.forEach((m) => m.classList.remove('active'));
        tabContents.forEach((t) => (t.style.display = 'none'));

        btn.classList.add('active');
        const activeTabEl = document.getElementById(targetTab);
        if (activeTabEl) activeTabEl.style.display = 'block';

        if (targetTab === 'tab-vault') {
          pageTitle.innerText = 'Vault Items';
          pageSubtitle.innerText = 'Manage, view, and organize all your encrypted credentials & 2FA keys.';
          renderTable();
        } else if (targetTab === 'tab-audit') {
          pageTitle.innerText = 'Security Audit & 2FA';
          pageSubtitle.innerText = 'Analyze password entropy, 2FA coverage, and account risks.';
          runSecurityAudit();
        } else if (targetTab === 'tab-backup') {
          pageTitle.innerText = 'Import / Export';
          pageSubtitle.innerText = 'Securely backup or restore your vault credentials & 2FA keys.';
        } else if (targetTab === 'tab-settings') {
          pageTitle.innerText = 'Settings & Account';
          pageSubtitle.innerText = 'Configure auto-lock and master key.';
        }
      });
    });
  }

  // ──────────────────────────────────────────────
  // Event Listeners
  // ──────────────────────────────────────────────

  function setupEventListeners() {
    // Dashboard Unlock
    dashUnlockForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      dashUnlockErr.innerText = '';
      const pass = dashUnlockPass.value;

      try {
        const data = await chrome.storage.local.get(['vaultMeta', 'encryptedVault']);
        if (!data.vaultMeta) {
          dashUnlockErr.innerText = 'Vault not initialized yet.';
          return;
        }

        const salt = CryptoEngine.base64ToBytes(data.vaultMeta.salt);
        const derivedKey = await CryptoEngine.deriveKey(pass, salt);

        let isValid = false;
        if (data.vaultMeta.authCheck) {
          isValid = await CryptoEngine.verifyKey(data.vaultMeta.authCheck, derivedKey);
        } else if (data.vaultMeta.hash) {
          // Legacy fallback: check hash and upgrade schema
          const hash = await CryptoEngine.hashPassword(pass, salt);
          if (hash === data.vaultMeta.hash) {
            isValid = true;
            const authCheck = await CryptoEngine.createAuthCheck(derivedKey);
            const updatedMeta = { ...data.vaultMeta, authCheck };
            delete updatedMeta.hash;
            await chrome.storage.local.set({ vaultMeta: updatedMeta });
          }
        }

        if (!isValid) {
          dashUnlockErr.innerText = 'Incorrect Master Password.';
          return;
        }

        activeKey = derivedKey;
        window.tempKey = activeKey;
        await loadVaultData();

        await chrome.runtime.sendMessage({ action: 'UNLOCK_SUCCESS' });
        hideLockOverlay();
        showToast('Dashboard Unlocked');
      } catch (err) {
        console.error(err);
        dashUnlockErr.innerText = 'Error unlocking vault.';
      }
    });

    function clearUnlockedView() {
      activeKey = null;
      window.tempKey = null;
      decryptedVault = [];
      vaultTableBody.replaceChildren();
      auditIssuesList.replaceChildren();
      showLockOverlay();
    }

    chrome.runtime.onMessage.addListener(message => {
      if (message.action === 'VAULT_LOCKED' && activeKey) clearUnlockedView();
    });

    lockDashboardBtn.addEventListener('click', () => {
      clearUnlockedView();
      chrome.runtime.sendMessage({ action: 'LOCK_VAULT' });
      showToast('Vault Locked');
    });

    optionsSearch.addEventListener('input', renderTable);

    // Import / Export
    exportCsvBtn.addEventListener('click', () => {
      if (confirm('WARNING: CSV export contains UNENCRYPTED passwords and 2FA secrets. Proceed?')) {
        let csvContent = "Title,Username,Password,URL,Notes,2FA Secret\n";
        decryptedVault.forEach(item => {
          const row = [
            sanitizeCsvCell(item.title),
            sanitizeCsvCell(item.username),
            sanitizeCsvCell(item.password),
            sanitizeCsvCell(item.url),
            sanitizeCsvCell(item.notes),
            sanitizeCsvCell(item.totp)
          ];
          csvContent += row.join(",") + "\n";
        });
        const blob = new Blob([csvContent], { type: 'text/csv' });
        downloadFile(blob, `ciphervault_backup_${getFormattedDate()}.csv`);
        showToast('CSV Backup Exported');
      }
    });

    exportEncryptedBtn.addEventListener('click', async () => {
      const data = await chrome.storage.local.get(['vaultMeta', 'encryptedVault']);
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      downloadFile(blob, `ciphervault_encrypted_backup_${getFormattedDate()}.json`);
      showToast('Encrypted Backup Exported');
    });

    exportPlaintextBtn.addEventListener('click', () => {
      if (confirm('WARNING: Plaintext export contains UNENCRYPTED passwords and 2FA secrets. Proceed?')) {
        const blob = new Blob([JSON.stringify(decryptedVault, null, 2)], { type: 'application/json' });
        downloadFile(blob, `ciphervault_plaintext_backup_${getFormattedDate()}.json`);
        showToast('Plaintext Backup Exported');
      }
    });

    triggerFileBtn.addEventListener('click', () => importFileInput.click());
    importFileInput.addEventListener('change', (e) => {
      if (e.target.files.length > 0) {
        fileNameDisplay.innerText = e.target.files[0].name;
      }
    });

    importSubmitBtn.addEventListener('click', handleImportBackup);

    // Auto-Lock Setting
    chrome.storage.local.get(['vaultSettings'], (res) => {
      if (res.vaultSettings?.autoLockMinutes !== undefined) {
        settingAutolock.value = res.vaultSettings.autoLockMinutes;
      }
    });

    settingAutolock.addEventListener('change', () => {
      const val = parseInt(settingAutolock.value, 10);
      chrome.storage.local.get(['vaultSettings'], (res) => {
        const updated = { ...(res.vaultSettings || {}), autoLockMinutes: val };
        chrome.storage.local.set({ vaultSettings: updated });
        showToast(`Auto-lock set to ${val === 0 ? 'Never' : val + ' mins'}`);
      });
    });

    changeMasterForm.addEventListener('submit', handleChangeMasterPassword);

    purgeVaultBtn.addEventListener('click', () => {
      if (confirm('CRITICAL WARNING: This will permanently delete ALL stored passwords, 2FA keys, and reset your master key. Are you sure?')) {
        chrome.storage.local.clear(() => {
          chrome.runtime.sendMessage({ action: 'LOCK_VAULT' });
          location.reload();
        });
      }
    });


  }

  // ──────────────────────────────────────────────
  // Lock Overlay
  // ──────────────────────────────────────────────

  function showLockOverlay() {
    lockOverlay.style.display = 'flex';
    sidebarLockText.innerText = 'Locked';
    sidebarLockText.style.color = '#ef4444';
  }

  function hideLockOverlay() {
    lockOverlay.style.display = 'none';
    sidebarLockText.innerText = 'Unlocked';
    sidebarLockText.style.color = '#10b981';
  }

  // ──────────────────────────────────────────────
  // Vault Data
  // ──────────────────────────────────────────────

  async function loadVaultData() {
    try {
      const res = await chrome.storage.local.get(['encryptedVault']);
      if (res.encryptedVault && res.encryptedVault.ciphertext) {
        const jsonStr = await CryptoEngine.decrypt(res.encryptedVault.ciphertext, res.encryptedVault.iv, activeKey);
        decryptedVault = JSON.parse(jsonStr);
      } else {
        decryptedVault = [];
      }
    } catch (err) {
      console.error('Failed to load vault:', err);
      decryptedVault = [];
    }

    renderTable();
  }

  async function saveVaultData() {
    if (!activeKey) return;
    try {
      const jsonStr = JSON.stringify(decryptedVault);
      const encrypted = await CryptoEngine.encrypt(jsonStr, activeKey);
      await chrome.storage.local.set({ encryptedVault: encrypted });
    } catch (err) {
      console.error('Save failed:', err);
    }
  }

  // ──────────────────────────────────────────────
  // Vault Table
  // ──────────────────────────────────────────────

  async function renderTable() {
    const q = optionsSearch.value.toLowerCase().trim();
    vaultTableBody.innerHTML = '';

    const filtered = decryptedVault.filter((item) => {
      return (
        item.title.toLowerCase().includes(q) ||
        item.username.toLowerCase().includes(q) ||
        (item.url && item.url.toLowerCase().includes(q)) ||
        (item.totp && item.totp.toLowerCase().includes(q))
      );
    });

    totalCount.innerText = filtered.length;

    if (filtered.length === 0) {
      optionsEmptyState.style.display = 'block';
      return;
    } else {
      optionsEmptyState.style.display = 'none';
    }

    for (const item of filtered) {
      const tr = document.createElement('tr');

      let totpBadge = '<span style="color:#64748b; font-size:12px;">Not Configured</span>';
      if (item.totp) {
        const res = await CryptoEngine.generateTOTP(item.totp);
        if (res) {
          const formatted = res.code.substring(0, 3) + ' ' + res.code.substring(3);
          totpBadge = `<span style="background:rgba(6,182,212,0.15); border:1px solid rgba(6,182,212,0.3); color:#06b6d4; padding:3px 8px; border-radius:4px; font-family:var(--font-mono); font-weight:700; font-size:12px;">${formatted}</span>`;
        }
      }

      const safeUrl = sanitizeUrl(item.url);
      const urlCellHtml = safeUrl
        ? `<a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" style="color:#06b6d4; text-decoration:none;">${escapeHtml(safeUrl)}</a>`
        : (item.url ? `<span>${escapeHtml(item.url)}</span>` : '<span style="color:#64748b;">N/A</span>');

      tr.innerHTML = `
        <td><strong>${escapeHtml(item.title)}</strong></td>
        <td>${escapeHtml(item.username)}</td>
        <td><span class="pass-font">••••••••••••</span></td>
        <td>${totpBadge}</td>
        <td>${urlCellHtml}</td>
        <td>
          <div class="table-actions">
            <button class="tbl-btn copy-pass-btn">Copy Pass</button>
            ${item.totp ? '<button class="tbl-btn copy-totp-btn" style="color:#06b6d4;">Copy 2FA</button>' : ''}
            <button class="tbl-btn del-btn">Delete</button>
          </div>
        </td>
      `;

      tr.querySelector('.copy-pass-btn').onclick = () => {
        copyToClipboardSecure(item.password, 'Password');
      };

      const copyTotp = tr.querySelector('.copy-totp-btn');
      if (copyTotp) {
        copyTotp.onclick = async () => {
          const latest = await CryptoEngine.generateTOTP(item.totp);
          if (latest) {
            copyToClipboardSecure(latest.code, `2FA Code (${latest.code})`);
          }
        };
      }

      tr.querySelector('.del-btn').onclick = async () => {
        if (confirm(`Delete credential for "${item.title}"?`)) {
          decryptedVault = decryptedVault.filter((i) => i.id !== item.id);
          await saveVaultData();
          renderTable();
          showToast('Credential Deleted');
        }
      };

      vaultTableBody.appendChild(tr);
    }
  }

  // ──────────────────────────────────────────────
  // Security Audit
  // ──────────────────────────────────────────────

  function runSecurityAudit() {
    if (decryptedVault.length === 0) {
      auditScoreNum.innerText = '100%';
      auditScoreLabel.innerText = 'No accounts in vault';
      auditScoreFill.style.width = '100%';
      metric2FA.innerText = '0%';
      metricWeak.innerText = '0';
      metricReused.innerText = '0';
      auditIssuesList.innerHTML = '<p style="color:#94a3b8;">Add credentials to calculate security score.</p>';
      return;
    }

    let weakCount = 0;
    let reusedCount = 0;
    let totpCount = 0;

    const passFrequency = {};
    const issues = [];

    decryptedVault.forEach((item) => {
      passFrequency[item.password] = (passFrequency[item.password] || 0) + 1;
      if (item.totp) totpCount++;
    });

    decryptedVault.forEach((item) => {
      const evalRes = CryptoEngine.evaluateStrength(item.password);

      if (evalRes.score < 65) {
        weakCount++;
        issues.push({
          title: `Weak Password on ${item.title}`,
          desc: `Score: ${evalRes.label} (${evalRes.entropy} bits entropy). ${evalRes.warnings.join(', ')}`,
          type: 'weak',
          item
        });
      }

      if (passFrequency[item.password] > 1) {
        reusedCount++;
        issues.push({
          title: `Reused Password on ${item.title}`,
          desc: `This exact password is shared across ${passFrequency[item.password]} accounts.`,
          type: 'reused',
          item
        });
      }

      if (!item.totp) {
        issues.push({
          title: `Missing 2FA Protection for ${item.title}`,
          desc: 'Account does not have a 2FA TOTP Secret Key configured in CipherVault.',
          type: '2fa',
          item
        });
      }
    });

    const total = decryptedVault.length;
    const totpRate = Math.round((totpCount / total) * 100);
    const weakPenalty = (weakCount / total) * 35;
    const reusedPenalty = (reusedCount / total) * 35;
    const noTotpPenalty = ((total - totpCount) / total) * 30;

    const healthScore = Math.max(0, Math.round(100 - (weakPenalty + reusedPenalty + noTotpPenalty)));

    auditScoreNum.innerText = healthScore + '%';
    auditScoreFill.style.width = healthScore + '%';
    metric2FA.innerText = totpRate + '%';
    metricWeak.innerText = weakCount;
    metricReused.innerText = reusedCount;

    if (healthScore >= 85) {
      auditScoreLabel.innerText = 'Excellent Security Status';
      auditScoreFill.style.backgroundColor = '#10b981';
    } else if (healthScore >= 65) {
      auditScoreLabel.innerText = 'Good (Some Improvements Needed)';
      auditScoreFill.style.backgroundColor = '#3b82f6';
    } else {
      auditScoreLabel.innerText = 'At Risk (Action Required)';
      auditScoreFill.style.backgroundColor = '#ef4444';
    }

    auditIssuesList.innerHTML = '';
    if (issues.length === 0) {
      auditIssuesList.innerHTML = '<p style="color:#10b981; font-weight:600;">🎉 All accounts are highly secure and protected with 2FA!</p>';
      return;
    }

    issues.forEach((iss) => {
      const card = document.createElement('div');
      card.className = 'issue-card';

      let actionBtnText = 'Fix Issue';
      if (iss.type === 'weak' || iss.type === 'reused') {
        actionBtnText = 'Upgrade Password';
      } else if (iss.type === '2fa') {
        actionBtnText = 'Add 2FA Secret';
      }

      card.innerHTML = `
        <div class="issue-info">
          <h4>${escapeHtml(iss.title)}</h4>
          <p>${escapeHtml(iss.desc)}</p>
        </div>
        <button class="btn primary-btn fix-issue-btn">${actionBtnText}</button>
      `;

      card.querySelector('.fix-issue-btn').onclick = async () => {
        if (iss.type === '2fa') {
          const key = prompt(`Enter 2FA Secret Key for "${iss.item.title}":`, '');
          if (key) {
            iss.item.totp = key.trim();
            await saveVaultData();
            runSecurityAudit();
            showToast(`2FA Authenticator configured for ${iss.item.title}`);
          }
        } else {
          const newPass = CryptoEngine.generatePassword({ length: 20 });
          iss.item.password = newPass;
          iss.item.updatedAt = Date.now();
          await saveVaultData();
          runSecurityAudit();
          showToast(`Upgraded strong password for ${iss.item.title}`);
        }
      };

      auditIssuesList.appendChild(card);
    });
  }

  async function handleImportBackup() {
    const file = importFileInput.files[0];
    if (!file) {
      showToast('Please select a backup file first.');
      return;
    }

    const reader = new FileReader();
    reader.onload = async (e) => {
      try {
        if (file.name.endsWith('.csv')) {
          const rows = parseCsvRows(e.target.result);
          let newItemsCount = 0;
          // Skip header row at index 0
          for (let i = 1; i < rows.length; i++) {
            const cells = rows[i];
            if (!cells || cells.length < 3) continue;

            const title = cleanCsvCell(cells[0]);
            const username = cleanCsvCell(cells[1]);
            const password = cleanCsvCell(cells[2]);
            const url = cleanCsvCell(cells[3] || '');
            const notes = cleanCsvCell(cells[4] || '');
            const totp = cleanCsvCell(cells[5] || '');

            if (title && username && password) {
              decryptedVault.unshift({
                id: Date.now().toString(36) + Math.random().toString(36).substr(2, 5),
                title,
                username,
                password,
                url,
                notes,
                totp,
                updatedAt: Date.now()
              });
              newItemsCount++;
            }
          }
          if (newItemsCount > 0) {
            await saveVaultData();
            renderTable();
            showToast(`Imported ${newItemsCount} items from CSV!`);
          } else {
            showToast('No valid items found in CSV.');
          }
        } else {
          const content = JSON.parse(e.target.result);
          if (content.vaultMeta && content.encryptedVault) {
            await chrome.storage.local.set(content);
            showToast('Encrypted backup restored! Reloading...');
            setTimeout(() => location.reload(), 1500);
          } else if (Array.isArray(content)) {
            decryptedVault = content;
            await saveVaultData();
            renderTable();
            showToast('Plaintext backup imported successfully!');
          } else {
            showToast('Invalid backup file format.');
          }
        }
      } catch (err) {
        console.error('Import error:', err);
        showToast('Error parsing backup file.');
      }
    };
    reader.readAsText(file);
  }

  // ──────────────────────────────────────────────
  // Master Password Change
  // ──────────────────────────────────────────────

  async function handleChangeMasterPassword(e) {
    e.preventDefault();
    changePassMsg.innerText = '';

    if (!activeKey) {
      changePassMsg.innerText = 'Please unlock the dashboard first.';
      changePassMsg.style.color = '#ef4444';
      return;
    }

    const curr = changeCurrPass.value;
    const newP = changeNewPass.value;

    if (!newP || newP.length < 8) {
      changePassMsg.innerText = 'New master password must be at least 8 characters.';
      changePassMsg.style.color = '#ef4444';
      return;
    }

    try {
      const data = await chrome.storage.local.get(['vaultMeta', 'encryptedVault']);
      if (!data.vaultMeta) {
        changePassMsg.innerText = 'Vault not initialized.';
        changePassMsg.style.color = '#ef4444';
        return;
      }

      const salt = CryptoEngine.base64ToBytes(data.vaultMeta.salt);
      const currDerivedKey = await CryptoEngine.deriveKey(curr, salt);

      let isValid = false;
      if (data.vaultMeta.authCheck) {
        isValid = await CryptoEngine.verifyKey(data.vaultMeta.authCheck, currDerivedKey);
      } else if (data.vaultMeta.hash) {
        const currHash = await CryptoEngine.hashPassword(curr, salt);
        isValid = (currHash === data.vaultMeta.hash);
      }

      if (!isValid) {
        changePassMsg.innerText = 'Current Master Password incorrect.';
        changePassMsg.style.color = '#ef4444';
        return;
      }

      // Ensure decrypted vault data is loaded using verified key to prevent data loss
      if (data.encryptedVault && data.encryptedVault.ciphertext) {
        const jsonStr = await CryptoEngine.decrypt(data.encryptedVault.ciphertext, data.encryptedVault.iv, currDerivedKey);
        decryptedVault = JSON.parse(jsonStr);
      }

      const newSalt = CryptoEngine.getRandomBytes(CryptoEngine.SALT_BYTE_LENGTH);
      const newSaltBase64 = CryptoEngine.bytesToBase64(newSalt);
      const newKey = await CryptoEngine.deriveKey(newP, newSalt);
      const newAuthCheck = await CryptoEngine.createAuthCheck(newKey);

      const jsonStr = JSON.stringify(decryptedVault);
      const newEncrypted = await CryptoEngine.encrypt(jsonStr, newKey);

      await chrome.storage.local.set({
        vaultMeta: { salt: newSaltBase64, authCheck: newAuthCheck, created: Date.now() },
        encryptedVault: newEncrypted
      });

      activeKey = newKey;
      window.tempKey = newKey;

      chrome.runtime.sendMessage({ action: 'CACHE_VAULT_FOR_AUTOFILL', items: decryptedVault }).catch(() => {});

      changeMasterForm.reset();
      changePassMsg.innerText = 'Master password updated & vault re-encrypted!';
      changePassMsg.style.color = '#10b981';
      showToast('Master Password Updated');
    } catch (err) {
      console.error(err);
      changePassMsg.innerText = 'Error re-encrypting vault.';
      changePassMsg.style.color = '#ef4444';
    }
  }

  // ──────────────────────────────────────────────
  // Utilities
  // ──────────────────────────────────────────────

  let activeClipboardTimeout = null;

  async function copyToClipboardSecure(text, label) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      chrome.storage.local.get(['vaultSettings'], (res) => {
        const secs = res.vaultSettings?.clipboardClearSeconds ?? 30;
        if (secs > 0) {
          showToast(`${label} copied (auto-clears in ${secs}s)`);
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
          showToast(`${label} copied to clipboard`);
        }
      });
    } catch (err) {
      console.error('Clipboard write failed:', err);
      showToast('Failed to copy to clipboard');
    }
  }

  function sanitizeCsvCell(val) {
    let str = val == null ? '' : String(val);
    if (/^[\=\+\-\@\t\r]/.test(str)) {
      str = "'" + str;
    }
    return `"${str.replace(/"/g, '""')}"`;
  }

  function cleanCsvCell(val) {
    let str = (val || '').replace(/^"|"$/g, '').replace(/""/g, '"').trim();
    if (/^'[\=\+\-\@]/.test(str)) {
      str = str.substring(1);
    }
    return str;
  }

  function parseCsvRows(text) {
    const rows = [];
    let currentRow = [];
    let currentCell = '';
    let insideQuote = false;

    for (let i = 0; i < text.length; i++) {
      const char = text[i];
      const nextChar = text[i + 1];

      if (char === '"') {
        if (insideQuote && nextChar === '"') {
          currentCell += '"';
          i++;
        } else {
          insideQuote = !insideQuote;
        }
      } else if (char === ',' && !insideQuote) {
        currentRow.push(currentCell.trim());
        currentCell = '';
      } else if ((char === '\r' || char === '\n') && !insideQuote) {
        if (char === '\r' && nextChar === '\n') i++;
        currentRow.push(currentCell.trim());
        if (currentRow.some(c => c.length > 0)) {
          rows.push(currentRow);
        }
        currentRow = [];
        currentCell = '';
      } else {
        currentCell += char;
      }
    }
    if (currentCell.length > 0 || currentRow.length > 0) {
      currentRow.push(currentCell.trim());
      if (currentRow.some(c => c.length > 0)) {
        rows.push(currentRow);
      }
    }
    return rows;
  }

  function sanitizeUrl(rawUrl) {
    if (!rawUrl) return null;
    try {
      let normalized = rawUrl.trim();
      if (!/^https?:\/\//i.test(normalized)) {
        normalized = 'https://' + normalized;
      }
      const parsed = new URL(normalized);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed.href;
      }
    } catch (e) {}
    return null;
  }

  function downloadFile(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function getFormattedDate() {
    const d = new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  }

  function showToast(msg) {
    toast.innerText = msg;
    toast.classList.add('show');
    setTimeout(() => toast.classList.remove('show'), 2500);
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
