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

  console.log("CipherVault Service Worker Installed.");
});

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
  chrome.runtime.sendMessage({ action: "VAULT_LOCKED", reason }).catch(() => {});
}

// ──────────────────────────────────────────────
// Message Dispatcher
// ──────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  switch (message.action) {

    case "GET_LOCK_STATUS":
      sendResponse({ isUnlocked, sessionUnlockTime });
      break;

    case "UNLOCK_SUCCESS":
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

    // Popup calls this after decrypting vault — stores items in memory
    // so content script can request matches without re-decrypting.
    case "CACHE_VAULT_FOR_AUTOFILL":
      if (Array.isArray(message.items)) {
        cachedVaultItems = message.items;
      }
      sendResponse({ status: "ok" });
      break;

    // Content script calls this when user clicks the shield badge.
    // Returns matching credential stubs (no passwords) for the given hostname.
    case "GET_AUTOFILL_CREDENTIALS": {
      if (!isUnlocked || cachedVaultItems.length === 0) {
        sendResponse({ status: "locked" });
        break;
      }
      const hostname = (message.hostname || "").toLowerCase().replace(/^www\./, "");
      const matches = cachedVaultItems
        .filter((item) => {
          if (!hostname) return true;
          const itemHost = (item.url || "").toLowerCase().replace(/^www\./, "").replace(/https?:\/\//, "").split("/")[0];
          return itemHost.includes(hostname) || hostname.includes(itemHost);
        })
        .map((item) => ({
          id: item.id,
          title: item.title,
          username: item.username,
          hasTotp: !!item.totp
        }));

      // If no domain match, return all items so user can still pick
      if (matches.length === 0) {
        const all = cachedVaultItems.map((item) => ({
          id: item.id,
          title: item.title,
          username: item.username,
          hasTotp: !!item.totp
        }));
        sendResponse({ status: "ok", matches: all, allItems: true });
      } else {
        sendResponse({ status: "ok", matches, allItems: false });
      }
      break;
    }

    // Content script calls this after user picks a credential — returns
    // the full credential (username + password + totp) for filling.
    case "FILL_CREDENTIAL": {
      if (!isUnlocked) {
        sendResponse({ status: "locked" });
        break;
      }
      const item = cachedVaultItems.find((i) => i.id === message.id);
      if (!item) {
        sendResponse({ status: "not_found" });
        break;
      }

      // Generate TOTP asynchronously if secret exists
      if (item.totp) {
        globalThis.CryptoEngine.generateTOTP(item.totp).then(totpObj => {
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
      lockVault("User manual lock");
      sendResponse({ status: "ok", isUnlocked: false });
      break;

    case "SAVE_AUTO_CAPTURED_CREDENTIAL":
      saveCapturedCredential(message.credential).then((res) => {
        sendResponse(res);
      });
      return true; // async

    default:
      sendResponse({ status: "unknown_action" });
      break;
  }

  return true;
});

// ──────────────────────────────────────────────
// Auto-capture helper
// ──────────────────────────────────────────────

async function saveCapturedCredential(cred) {
  return new Promise((resolve) => {
    const newItem = {
      id: Date.now().toString(36) + Math.random().toString(36).substr(2, 5),
      title: cred.title || cred.domain || "Web Account",
      username: cred.username,
      password: cred.password,
      url: cred.url,
      notes: "Auto-captured on " + new Date().toLocaleDateString(),
      updatedAt: Date.now()
    };

    // Add to in-memory cache too so autofill works immediately
    cachedVaultItems.unshift(newItem);

    chrome.storage.local.get(["autoCapturedItems"], (res) => {
      const list = res.autoCapturedItems || [];
      list.unshift(newItem);
      chrome.storage.local.set({ autoCapturedItems: list }, () => {
        resolve({ status: "saved", item: newItem });
      });
    });
  });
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
