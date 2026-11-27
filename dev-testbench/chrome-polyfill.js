/**
 * CipherVault - Standalone Web & Testbench Polyfill
 * Emulates chrome.storage (via localStorage) and chrome.runtime when running
 * outside the Chrome extension context (e.g. localhost testbench or demo pages).
 * In a real Chrome extension environment, native chrome.* APIs are preserved untouched.
 */
(function () {
  // If running in a real extension with storage permission, preserve native APIs
  if (typeof globalThis.chrome !== 'undefined' && globalThis.chrome.storage && globalThis.chrome.storage.local) {
    return;
  }

  const memoryStore = {};
  const messageListeners = [];
  const channel = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('ciphervault-runtime-channel') : null;

  const mockStorage = {
    get(keys, callback) {
      const result = {};
      const keyList = Array.isArray(keys) ? keys : (typeof keys === 'string' ? [keys] : Object.keys(keys || {}));
      keyList.forEach((k) => {
        try {
          const val = localStorage.getItem('ciphervault_' + k);
          if (val !== null) result[k] = JSON.parse(val);
        } catch (_) {}
      });
      if (typeof callback === 'function') callback(result);
      return Promise.resolve(result);
    },
    set(items, callback) {
      Object.entries(items || {}).forEach(([k, v]) => {
        try {
          localStorage.setItem('ciphervault_' + k, JSON.stringify(v));
        } catch (_) {}
      });
      if (typeof callback === 'function') callback();
      return Promise.resolve();
    },
    remove(keys, callback) {
      const keyList = Array.isArray(keys) ? keys : [keys];
      keyList.forEach((k) => {
        try {
          localStorage.removeItem('ciphervault_' + k);
        } catch (_) {}
      });
      if (typeof callback === 'function') callback();
      return Promise.resolve();
    },
    clear(callback) {
      Object.keys(localStorage).forEach((k) => {
        if (k.startsWith('ciphervault_')) localStorage.removeItem(k);
      });
      if (typeof callback === 'function') callback();
      return Promise.resolve();
    }
  };

  const mockSessionStorage = {
    get(keys, callback) {
      const result = {};
      const keyList = Array.isArray(keys) ? keys : [keys];
      keyList.forEach((k) => {
        if (memoryStore[k] !== undefined) result[k] = memoryStore[k];
      });
      if (typeof callback === 'function') callback(result);
      return Promise.resolve(result);
    },
    set(items, callback) {
      Object.entries(items || {}).forEach(([k, v]) => {
        memoryStore[k] = v;
      });
      if (typeof callback === 'function') callback();
      return Promise.resolve();
    },
    remove(keys, callback) {
      const keyList = Array.isArray(keys) ? keys : [keys];
      keyList.forEach((k) => delete memoryStore[k]);
      if (typeof callback === 'function') callback();
      return Promise.resolve();
    },
    clear(callback) {
      Object.keys(memoryStore).forEach((k) => delete memoryStore[k]);
      if (typeof callback === 'function') callback();
      return Promise.resolve();
    }
  };

  const mockRuntime = {
    id: 'ciphervault-mock-id',
    getURL(path) {
      return path ? (location.origin + '/' + path.replace(/^\//, '')) : location.origin;
    },
    sendMessage(message, callback) {
      let result = { status: 'ok', isUnlocked: false };
      if (message.action === 'SAVE_AUTO_CAPTURED_CREDENTIAL') {
        const { username, password, url } = message.credential;
        const item = { id: crypto.randomUUID(), title: location.hostname, username, password, url, notes: "", updatedAt: Date.now() };
        (memoryStore.pendingCapturedItems ||= []).push(item);
        result = { status: 'saved' };
      } else if (message.action === 'GET_PENDING_CAPTURED_ITEMS') {
        result.items = structuredClone(memoryStore.pendingCapturedItems || []);
      } else if (message.action === 'ACK_PENDING_CAPTURED_ITEMS') {
        memoryStore.pendingCapturedItems = (memoryStore.pendingCapturedItems || []).filter(item => !message.ids.includes(item.id));
      }
      if (channel) {
        try { channel.postMessage(message); } catch (_) {}
      }
      if (typeof callback === 'function') {
        setTimeout(() => callback(result), 0);
      }
      return Promise.resolve(result);
    },
    onMessage: {
      addListener(listener) {
        messageListeners.push(listener);
        if (channel) {
          channel.onmessage = (e) => {
            listener(e.data, { id: 'ciphervault-mock-id', url: location.href }, () => {});
          };
        }
      },
      removeListener(listener) {
        const idx = messageListeners.indexOf(listener);
        if (idx !== -1) messageListeners.splice(idx, 1);
      }
    }
  };

  const chromeMock = {
    storage: {
      local: mockStorage,
      session: mockSessionStorage
    },
    runtime: mockRuntime,
    alarms: {
      create() {},
      clear() {},
      onAlarm: { addListener() {} }
    },
    tabs: {
      query(opts, callback) {
        if (typeof callback === 'function') {
          callback([{ id: 1, url: window.location.href }]);
        }
      },
      sendMessage(tabId, message, callback) {
        if (typeof callback === 'function') callback({ status: 'ok' });
      }
    }
  };

  globalThis.__cvMockChrome = chromeMock;
  try {
    globalThis.chrome = chromeMock;
  } catch (_) {}
})();
