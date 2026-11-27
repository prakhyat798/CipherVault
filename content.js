/**
 * CipherVault - In-Page Content Script (with Auto-Capture Password Prompt & 2FA)
 * Detects login & 2FA forms, injects auto-fill badges, intercepts form submissions,
 * and renders interactive floating "Save Password to CipherVault?" prompt modals.
 */

(function () {
  const chrome = (typeof window !== 'undefined' && window.chrome?.storage?.local)
    ? window.chrome
    : (window.__cvMockChrome || window.chrome);

  const BADGE_CLASS = 'ciphervault-input-badge';

  /**
   * Dispatches input and change events for framework state (React, Vue, Svelte)
   */
  function setNativeInputValue(element, value) {
    const valueSetter = Object.getOwnPropertyDescriptor(element, 'value')?.set;
    const prototype = Object.getPrototypeOf(element);
    const prototypeValueSetter = Object.getOwnPropertyDescriptor(prototype, 'value')?.set;

    if (prototypeValueSetter && valueSetter !== prototypeValueSetter) {
      prototypeValueSetter.call(element, value);
    } else if (valueSetter) {
      valueSetter.call(element, value);
    } else {
      element.value = value;
    }

    element.dispatchEvent(new Event('input', { bubbles: true }));
    element.dispatchEvent(new Event('change', { bubbles: true }));
  }

  let lastCapturedPassword = '';

  let cvShadowHost = null;
  let cvShadowRoot = null;

  /**
   * Retrieves or creates an isolated Shadow Root for CipherVault UI elements
   */
  function getOrCreateShadowRoot() {
    if (cvShadowRoot && cvShadowHost && cvShadowHost.isConnected) {
      return cvShadowRoot;
    }
    if (cvShadowHost) {
      try { cvShadowHost.remove(); } catch (_) {}
    }

    cvShadowHost = document.createElement('div');
    cvShadowHost.id = 'ciphervault-extension-root';
    cvShadowHost.style.cssText = 'all: initial !important; position: static !important; z-index: 2147483647 !important;';

    cvShadowRoot = cvShadowHost.attachShadow({ mode: 'open' });

    if (typeof chrome !== 'undefined' && chrome.runtime?.getURL) {
      const link = document.createElement('link');
      link.rel = 'stylesheet';
      link.href = chrome.runtime.getURL('content.css');
      cvShadowRoot.appendChild(link);
    }

    (document.body || document.documentElement).appendChild(cvShadowHost);
    return cvShadowRoot;
  }

  /**
   * Attaches quick fill badge to password fields and 2FA OTP fields
   */
  function attachBadgesAndFormListeners() {
    if (!window.cvGlobalClickListenerAttached) {
      window.cvGlobalClickListenerAttached = true;
      document.addEventListener('click', (e) => {
        const target = e.target;
        const isButton = target.closest('button, input[type="submit"], input[type="button"]');
        const isLoginText = target.innerText && /log\s*in|sign\s*in|sign\s*up|submit|register|create|continue|join/i.test(target.innerText);
        const isSubmitType = target.type && /submit/i.test(target.type);
        
        if (isButton || isLoginText || isSubmitType) {
          const passwordInputs = document.querySelectorAll('input[type="password"]');
          passwordInputs.forEach(passInput => {
            if (passInput.value && passInput.value.length > 0 && passInput.value !== lastCapturedPassword) {
              handlePasswordCapture(passInput);
            }
          });
        }
      }, true);
    }

    const targets = document.querySelectorAll(
      'input[type="password"], input[autocomplete="one-time-code"], input[name*="otp"], input[name*="2fa"]'
    );

    targets.forEach((input) => {
      if (input.dataset.ciphervaultAttached) return;
      input.dataset.ciphervaultAttached = 'true';

      const parent = input.parentElement;
      if (parent) {
        const compStyle = window.getComputedStyle(parent);
        if (compStyle.position === 'static') {
          parent.style.position = 'relative';
        }

        const badge = document.createElement('div');
        badge.className = BADGE_CLASS;
        badge.title = 'CipherVault Auto-Fill & 2FA';
        badge.innerHTML = `
          <svg viewBox="0 0 24 24">
            <path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 6c1.4 0 2.5 1.1 2.5 2.5 0 .9-.5 1.7-1.2 2.1l.7 2.9h-4l.7-2.9c-.7-.4-1.2-1.2-1.2-2.1C9.5 8.1 10.6 7 12 7z"/>
          </svg>
        `;

        badge.addEventListener('click', (e) => {
          e.preventDefault();
          e.stopPropagation();
          triggerAutofillForInput(input);
        });

        parent.appendChild(badge);
      }

      // Attach form submit interceptor for Auto-Capture
      const form = input.closest('form');
      if (form && !form.dataset.ciphervaultFormAttached) {
        form.dataset.ciphervaultFormAttached = 'true';
        form.addEventListener('submit', () => {
          const passInput = form.querySelector('input[type="password"]');
          if (passInput && passInput.value && passInput.value !== lastCapturedPassword) {
            handlePasswordCapture(passInput);
          }
        });
      }
    });
  }

  function handlePasswordCapture(passwordInput) {
    if (!passwordInput || !passwordInput.value) return;

    const usernameInput = findAssociatedUsernameInput(passwordInput);
    const username = usernameInput ? usernameInput.value : '';
    const password = passwordInput.value;
    const domain = window.location.hostname.replace(/^www\./, '');
    const fullUrl = window.location.href;

    if (!password) return;
    
    lastCapturedPassword = password; // Prevent duplicate prompts for the same password

    showAutoSavePromptModal({
      domain,
      url: fullUrl,
      username: username || 'User Account',
      password
    });
  }

  /**
   * Renders the Floating "Save Password to CipherVault?" Auto-Capture Modal
   */
  function showAutoSavePromptModal(cred) {
    const shadow = getOrCreateShadowRoot();
    const existing = shadow.querySelector('.ciphervault-save-prompt');
    if (existing) existing.remove();

    const prompt = document.createElement('div');
    prompt.className = 'ciphervault-save-prompt';

    prompt.innerHTML = `
      <div class="cv-prompt-header">
        <svg style="width:18px; height:18px; fill:#10b981;" viewBox="0 0 24 24">
          <path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 6c1.4 0 2.5 1.1 2.5 2.5 0 .9-.5 1.7-1.2 2.1l.7 2.9h-4l.7-2.9c-.7-.4-1.2-1.2-1.2-2.1C9.5 8.1 10.6 7 12 7z"/>
        </svg>
        <span>Save Password to CipherVault?</span>
      </div>
      <div class="cv-prompt-body">
        Save credentials for <strong>${escapeHtml(cred.domain)}</strong>?
        <div style="margin-top: 10px;">
          <label style="display:block; font-size:10px; color:#64748b; margin-bottom:4px; text-transform:uppercase; font-weight:700;">Username / ID</label>
          <input type="text" id="cv-prompt-username-input" value="${escapeHtml(cred.username === 'User Account' ? '' : cred.username)}" placeholder="Username or Email" style="width:100%; background:rgba(0,0,0,0.2); border:1px solid rgba(255,255,255,0.1); color:#fff; padding:6px 10px; border-radius:4px; font-size:12px; outline:none;" />
        </div>
      </div>
      <div class="cv-prompt-actions">
        <button class="cv-prompt-btn cv-btn-ignore" id="cv-prompt-ignore">Never</button>
        <button class="cv-prompt-btn cv-btn-save" id="cv-prompt-save">Save to Vault</button>
      </div>
    `;

    shadow.appendChild(prompt);

    // Prevent prompt from closing when clicking inside the input
    prompt.querySelector('#cv-prompt-username-input').addEventListener('click', (e) => e.stopPropagation());

    prompt.querySelector('#cv-prompt-ignore').onclick = () => {
      prompt.remove();
    };

    prompt.querySelector('#cv-prompt-save').onclick = () => {
      const editedUsername = prompt.querySelector('#cv-prompt-username-input').value.trim() || 'User Account';
      cred.username = editedUsername;
      
      if (typeof chrome !== 'undefined' && chrome.runtime) {
        chrome.runtime.sendMessage({
          action: "SAVE_AUTO_CAPTURED_CREDENTIAL",
          credential: cred
        }, (res) => {
          showToast(`Saved password for ${cred.domain} to CipherVault!`);
          prompt.remove();
        });
      } else {
        showToast(`Saved password for ${cred.domain} to CipherVault!`);
        prompt.remove();
      }
    };

    setTimeout(() => {
      if (prompt.parentNode) prompt.remove();
    }, 12000);
  }

  function findAssociatedUsernameInput(passwordInput) {
    const form = passwordInput.closest('form');
    if (form) {
      const inputs = Array.from(form.querySelectorAll('input[type="text"], input[type="email"], input[name*="user"], input[name*="email"]'));
      if (inputs.length > 0) return inputs[0];
    }

    const allInputs = Array.from(document.querySelectorAll('input'));
    const index = allInputs.indexOf(passwordInput);
    if (index > 0) {
      for (let i = index - 1; i >= 0; i--) {
        const type = allInputs[i].type;
        if (type === 'text' || type === 'email' || type === 'username') {
          return allInputs[i];
        }
      }
    }

    return null;
  }

  function triggerAutofillForInput(input) {
    const usernameInput = findAssociatedUsernameInput(input);

    if (typeof chrome !== 'undefined' && chrome.runtime) {
      const hostname = window.location.hostname;
      chrome.runtime.sendMessage({ action: "GET_AUTOFILL_CREDENTIALS", hostname }, (res) => {
        if (res?.status === "locked") {
          showToast("Please unlock CipherVault extension popup first.");
          return;
        }

        if (res?.status === "ok") {
          showAutofillModal(res.matches, input, usernameInput, hostname, res.allItems);
        }
      });
    } else {
      showToast("CipherVault active. Select credential to fill.");
    }
  }

  function showAutofillModal(matches, targetInput, usernameInput, hostname, isAllItems) {
    const shadow = getOrCreateShadowRoot();
    const existing = shadow.querySelector('.ciphervault-autofill-modal');
    if (existing) existing.remove();

    const modal = document.createElement('div');
    modal.className = 'ciphervault-autofill-modal';

    modal.innerHTML = `
      <div class="ciphervault-modal-header">
        <span>🛡️ CipherVault Quick Fill & 2FA</span>
        <button class="ciphervault-modal-close">&times;</button>
      </div>
      <div class="ciphervault-modal-body">
        <p style="font-size:12px; color:#94a3b8; margin-bottom:10px;">
          Select account for <strong>${escapeHtml(hostname)}</strong>:
        </p>
        <div id="cv-modal-items"></div>
      </div>
    `;

    shadow.appendChild(modal);

    const closeBtn = modal.querySelector('.ciphervault-modal-close');
    closeBtn.onclick = () => modal.remove();

    const itemsContainer = modal.querySelector('#cv-modal-items');

    if (!matches || matches.length === 0) {
      itemsContainer.innerHTML = `<div style="padding:10px; text-align:center; color:#94a3b8; font-size:12px;">No credentials found.</div>`;
      return;
    }

    matches.forEach(match => {
      const card = document.createElement('div');
      card.className = 'ciphervault-item-card';
      card.innerHTML = `
        <div class="ciphervault-item-title">${escapeHtml(match.title)}</div>
        <div class="ciphervault-item-user">${escapeHtml(match.username)} ${match.hasTotp ? ' • 2FA' : ''}</div>
      `;
      
      card.onclick = () => {
        chrome.runtime.sendMessage({ action: "FILL_CREDENTIAL", id: match.id }, async (res) => {
          if (res?.status === "ok" && res.credential) {
            const cred = res.credential;
            
            if (targetInput.autocomplete === 'one-time-code' || targetInput.name?.includes('otp') || targetInput.name?.includes('2fa')) {
              if (cred.totp) {
                setNativeInputValue(targetInput, cred.totp);
                showToast(`2FA Code (${cred.totp}) filled by CipherVault!`);
              } else {
                showToast('No 2FA secret found for this account.');
              }
            } else {
              if (usernameInput) setNativeInputValue(usernameInput, cred.username);
              setNativeInputValue(targetInput, cred.password);
              showToast('Login credentials populated!');
            }
          }
          modal.remove();
        });
      };
      itemsContainer.appendChild(card);
    });
  }

  function showToast(msg) {
    const shadow = getOrCreateShadowRoot();
    const toast = document.createElement('div');
    toast.className = 'ciphervault-toast';
    toast.style.cssText = `
      position: fixed;
      bottom: 24px;
      right: 24px;
      background: #065f46;
      color: #fff;
      padding: 10px 16px;
      border-radius: 8px;
      font-family: system-ui, sans-serif;
      font-size: 13px;
      font-weight: 600;
      z-index: 2147483647;
      box-shadow: 0 4px 12px rgba(0,0,0,0.4);
      animation: cvSlideIn 0.2s ease;
    `;
    toast.innerText = msg;
    shadow.appendChild(toast);
    setTimeout(() => toast.remove(), 2500);
  }

  function escapeHtml(str) {
    return (str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  if (typeof chrome !== 'undefined' && chrome.runtime) {
    chrome.runtime.onMessage.addListener((req, sender, sendResponse) => {
      if (req.action === "TRIGGER_AUTOFILL_PROMPT") {
        const passInput = document.querySelector('input[type="password"]');
        const otpInput = document.querySelector('input[autocomplete="one-time-code"], input[name*="otp"], input[name*="2fa"]');
        const userInput = document.querySelector('input[type="text"], input[type="email"]');

        if (req.credentials) {
          if (userInput && req.credentials.username) setNativeInputValue(userInput, req.credentials.username);
          if (passInput && req.credentials.password) setNativeInputValue(passInput, req.credentials.password);
          if (otpInput && req.credentials.totp) setNativeInputValue(otpInput, req.credentials.totp);
          showToast('Credentials & 2FA populated!');
        } else {
          if (passInput) triggerAutofillForInput(passInput);
        }
        sendResponse({ status: "ok" });
      }
    });
  }

  const observer = new MutationObserver(() => attachBadgesAndFormListeners());
  observer.observe(document.documentElement, { childList: true, subtree: true });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', attachBadgesAndFormListeners);
  } else {
    attachBadgesAndFormListeners();
  }
})();
