// HURRICANE VPN - Chromium background (Chrome, Edge, Brave, Opera, Vivaldi)
// Points the browser proxy at the local Rust core (default 127.0.0.1:1080),
// which chains the connection to your HURRICANE server.

async function setProxy(host, port) {
  const config = {
    mode: "fixed_servers",
    rules: {
      singleProxy: { scheme: "socks5", host: host, port: Number(port) },
      bypassList: ["localhost", "127.0.0.1", "<local>"]
    }
  };
  await chrome.proxy.settings.set({ value: config, scope: "regular" });
}

async function clearProxy() {
  await chrome.proxy.settings.clear({ scope: "regular" });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "connect") {
        await setProxy(msg.host, msg.port);
        await chrome.storage.local.set({ connected: true, host: msg.host, port: msg.port });
        sendResponse({ ok: true });
      } else if (msg.type === "disconnect") {
        await clearProxy();
        await chrome.storage.local.set({ connected: false });
        sendResponse({ ok: true });
      } else if (msg.type === "status") {
        const s = await chrome.storage.local.get(["connected", "host", "port"]);
        sendResponse({ ok: true, ...s });
      }
    } catch (e) {
      sendResponse({ ok: false, error: String(e) });
    }
  })();
  return true; // async response
});

// Restore state when the browser starts.
chrome.storage.local.get(["connected", "host", "port"]).then(async (s) => {
  if (s.connected && s.host && s.port) {
    try { await setProxy(s.host, s.port); } catch (e) { /* core not running yet */ }
  }
});
