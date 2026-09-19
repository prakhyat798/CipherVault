/**
 * CipherVault - Background Service Worker (Manifest V3)
 * Manages auto-lock timers, in-memory vault cache for autofill,
 * auto-capture credential saving, and context menus.
 */
import './crypto.js';


let isUnlocked = false;
let sessionUnlockTime = null;
let autoLockMinutes = 15;

// In-memory vault cache — populated when popup unlocks, cleared on lock.
// Allows content script to request matching credentials without needing
// to decrypt the vault again (decryption key lives only in popup memory).
let cachedVaultItems = [];

// ──────────────────────────────────────────────
// Initialization
// ──────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "ciphervault-autofill",
    title: "🔒 Autofill with CipherVault",
    contexts: ["editable"]
  });

  chrome.contextMenus.create({
    id: "ciphervault-generate",
    title: "⚡ Generate Strong Password",
    contexts: ["editable"]
  });

  chrome.storage.local.get(["vaultSettings"], (result) => {
    if (!result.vaultSettings) {
      chrome.storage.local.set({
        vaultSettings: {
          autoLockMinutes: 15,
          clipboardClearSeconds: 30,
          theme: "dark",
          autoPromptSave: true
        }
      });
    }
  });

  // Security cleanup: Purge any legacy unencrypted captured credentials from local storage
  chrome.storage.local.remove(["autoCapturedItems"]);

  console.log("CipherVault Service Worker Installed (Hardened Security Mode).");
});

chrome.runtime.onStartup.addListener(() => {
  // Purge any legacy unencrypted captured credentials on startup
  chrome.storage.local.remove(["autoCapturedItems"]);
});

// ──────────────────────────────────────────────
// Helpers for Sender Verification & Domain Matching
// ──────────────────────────────────────────────

function isInternalExtensionSender(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  if (!sender.url) return false;
  return sender.url.startsWith(chrome.runtime.getURL(''));
}

function getCallerHostname(sender) {
  const rawUrl = sender?.tab?.url || sender?.url || "";
  if (!rawUrl) return "";
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname.toLowerCase().replace(/^www\./, "");
  } catch (e) {
    return "";
  }
}

function isDomainMatch(itemUrl, callerHostname) {
  if (!itemUrl || !callerHostname) return false;
  try {
    let normalized = itemUrl.trim();
    if (!/^https?:\/\//i.test(normalized)) {
      normalized = 'https://' + normalized;
    }
    const itemHost = new URL(normalized).hostname.toLowerCase().replace(/^www\./, "");
    return callerHostname === itemHost || callerHostname.endsWith('.' + itemHost);
  } catch (e) {
    return false;
  }
}

// ──────────────────────────────────────────────
// Auto-Lock
// ──────────────────────────────────────────────

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "ciphervault-autolock") {
    lockVault("Auto-lock timeout reached.");
  }
});

function lockVault(reason = "") {
  isUnlocked = false;
  sessionUnlockTime = null;
  cachedVaultItems = []; // Clear in-memory vault on lock
  chrome.alarms.clear("ciphervault-autolock");
  if (chrome.storage.session) {
    chrome.storage.session.remove(["cachedVaultItems", "pendingCapturedItems"]).catch(() => {});
  }
  chrome.runtime.sendMessage({ action: "VAULT_LOCKED", reason }).catch(() => {});
}

// ──────────────────────────────────────────────
// Hardened Message Dispatcher
// ──────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!sender || sender.id !== chrome.runtime.id) {
    sendResponse({ status: "error", message: "Unauthorized sender extension ID" });
    return false;
  }

  const isInternal = isInternalExtensionSender(sender);

  switch (message.action) {

    case "GET_LOCK_STATUS":
      sendResponse({ isUnlocked, sessionUnlockTime });
      break;

    case "UNLOCK_SUCCESS":
      if (!isInternal) {
        sendResponse({ status: "forbidden", message: "Only internal extension pages can signal unlock" });
        return false;
      }
      isUnlocked = true;
      sessionUnlockTime = Date.now();
      chrome.storage.local.get(["vaultSettings"], (res) => {
        const mins = res.vaultSettings?.autoLockMinutes || 15;
        autoLockMinutes = mins;
        if (mins > 0) {
          chrome.alarms.create("ciphervault-autolock", { delayInMinutes: mins });
        }
      });
      sendResponse({ status: "ok", isUnlocked: true });
      break;

    // Internal popup/options calls this after decrypting vault
    case "CACHE_VAULT_FOR_AUTOFILL":
      if (!isInternal) {
        sendResponse({ status: "forbidden", message: "Only internal extension pages can cache vault" });
        return false;
      }
      if (Array.isArray(message.items)) {
        cachedVaultItems = message.items;
        if (chrome.storage.session) {
          chrome.storage.session.set({ cachedVaultItems: message.items }).catch(() => {});
        }
      }
      sendResponse({ status: "ok" });
      break;

    // Popup/options checks for any credentials auto-captured during this session to encrypt and save
    case "GET_PENDING_CAPTURED_ITEMS": {
      if (!isInternal) {
        sendResponse({ status: "forbidden" });
        return false;
      }
      if (chrome.storage.session) {
        chrome.storage.session.get(["pendingCapturedItems"], (res) => {
          sendResponse({ status: "ok", items: res.pendingCapturedItems || [] });
        });
        return true;
      } else {
        sendResponse({ status: "ok", items: [] });
      }
      break;
    }

    case "ACK_PENDING_CAPTURED_ITEMS": {
      if (!isInternal) {
        sendResponse({ status: "forbidden" });
        return false;
      }
      if (chrome.storage.session) {
        chrome.storage.session.remove("pendingCapturedItems").catch(() => {});
      }
      sendResponse({ status: "ok" });
      break;
    }

    // Content script calls this when user clicks the shield badge.
    // Returns matching credential stubs (NO PASSWORDS) ONLY for verified tab hostname.
    case "GET_AUTOFILL_CREDENTIALS": {
      if (!isUnlocked || cachedVaultItems.length === 0) {
        sendResponse({ status: "locked" });
        break;
      }

      const callerHost = getCallerHostname(sender);
      if (!callerHost) {
        sendResponse({ status: "error", message: "Unable to verify caller hostname" });
        break;
      }

      const matches = cachedVaultItems
        .filter((item) => isDomainMatch(item.url, callerHost))
        .map((item) => ({
          id: item.id,
          title: item.title,
          username: item.username,
          hasTotp: !!item.totp
        }));

      // Security fix: Never return all items to a webpage! Only return matches for this exact domain.
      sendResponse({ status: "ok", matches, allItems: false });
      break;
    }

    // Content script calls this after user explicitly selects a credential.
    // Must verify the item belongs to the sender's origin before returning secrets!
    case "FILL_CREDENTIAL": {
      if (!isUnlocked) {
        sendResponse({ status: "locked" });
        break;
      }

      const callerHost = getCallerHostname(sender);
      const item = cachedVaultItems.find((i) => i.id === message.id);
      if (!item) {
        sendResponse({ status: "not_found" });
        break;
      }

      // Security fix: Authorization check - ensure requested credential matches caller domain
      if (!isDomainMatch(item.url, callerHost)) {
        sendResponse({ status: "unauthorized", message: "Requested credential does not match page origin" });
        break;
      }

      // Generate TOTP asynchronously if secret exists
      if (item.totp) {
        globalThis.CryptoEngine.generateTOTP(item.totp).then((totpObj) => {
          sendResponse({
            status: "ok",
            credential: {
              username: item.username,
              password: item.password,
              totp: totpObj ? totpObj.code : null
            }
          });
        });
        return true; // async response
      } else {
        sendResponse({
          status: "ok",
          credential: {
            username: item.username,
            password: item.password,
            totp: null
          }
        });
      }
      break;
    }

    case "LOCK_VAULT":
      if (!isInternal) {
        sendResponse({ status: "forbidden", message: "Only internal extension pages can lock vault" });
        return false;
      }
      lockVault("User manual lock");
      sendResponse({ status: "ok", isUnlocked: false });
      break;

    case "SAVE_AUTO_CAPTURED_CREDENTIAL": {
      const callerHost = getCallerHostname(sender);
      const cred = message.credential || {};
      saveCapturedCredential(cred, callerHost).then((res) => {
        sendResponse(res);
      });
      return true; // async
    }

    default:
      sendResponse({ status: "unknown_action" });
      break;
  }

  return true;
});

// ──────────────────────────────────────────────
// Auto-capture helper (In-Memory / Session Only - Zero Plaintext Disk Leaks)
// ──────────────────────────────────────────────

async function saveCapturedCredential(cred, callerHost) {
  const verifiedUrl = cred.url && callerHost && cred.url.includes(callerHost) ? cred.url : `https://${callerHost}`;
  const newItem = {
    id: Date.now().toString(36) + Math.random().toString(36).substr(2, 5),
    title: cred.title || callerHost || "Web Account",
    username: cred.username,
    password: cred.password,
    url: verifiedUrl,
    notes: "Auto-captured on " + new Date().toLocaleDateString(),
    updatedAt: Date.now()
  };

  // Add to active in-memory cache so autofill works immediately
  cachedVaultItems.unshift(newItem);

  // Store in session storage ONLY (volatile memory, cleared on browser close, never persisted in chrome.storage.local)
  if (chrome.storage.session) {
    const res = await chrome.storage.session.get(["pendingCapturedItems"]);
    const list = res.pendingCapturedItems || [];
    list.unshift(newItem);
    await chrome.storage.session.set({ pendingCapturedItems: list });
  }

  // Notify any active extension window (popup or options) to persist encrypted item immediately
  chrome.runtime.sendMessage({ action: "NEW_CREDENTIAL_CAPTURED", item: newItem }).catch(() => {});

  return { status: "saved", item: newItem };
}

// ──────────────────────────────────────────────
// Context Menu Clicks
// ──────────────────────────────────────────────

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (!tab?.id) return;

  if (info.menuItemId === "ciphervault-autofill") {
    chrome.tabs.sendMessage(tab.id, { action: "TRIGGER_AUTOFILL_PROMPT" });
  } else if (info.menuItemId === "ciphervault-generate") {
    chrome.tabs.sendMessage(tab.id, { action: "FILL_GENERATED_PASSWORD" });
  }
});
