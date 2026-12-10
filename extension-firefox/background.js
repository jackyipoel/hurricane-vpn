// HURRICANE VPN - Firefox background
// Firefox routes proxy decisions through proxy.onRequest. When connected,
// every request goes to the local Rust core (SOCKS5, DNS resolved remotely
// so domain names do not leak to the local network).

let state = { connected: false, host: "127.0.0.1", port: 1080 };

browser.storage.local.get(["connected", "host", "port"]).then((s) => {
  state = { ...state, ...s };
  if (state.connected) setWebRtcProtection(true);
});


// WebRTC leak protection: without this, WebRTC can expose the real IP
// over UDP even while HTTP traffic goes through the proxy.
async function setWebRtcProtection(on) {
  try {
    if (on) {
      await browser.privacy.network.webRTCIPHandlingPolicy.set({
        value: "disable_non_proxied_udp"
      });
    } else {
      await browser.privacy.network.webRTCIPHandlingPolicy.clear({});
    }
  } catch (e) {
    // Fallback for Firefox versions without the policy setting:
    // disabling peer connections entirely also stops the leak.
    try { await browser.privacy.network.peerConnectionEnabled.set({ value: !on }); } catch (e2) {}
  }
}

browser.proxy.onRequest.addListener(
  (details) => {
    if (!state.connected) return { type: "direct" };
    try {
      const host = new URL(details.url).hostname;
      if (host === "localhost" || host === "127.0.0.1") return { type: "direct" };
    } catch (e) { /* fall through to proxy */ }
    return {
      type: "socks",
      host: state.host,
      port: Number(state.port),
      proxyDNS: true,
      failoverTimeout: 5
    };
  },
  { urls: ["<all_urls>"] }
);

browser.runtime.onMessage.addListener(async (msg) => {
  if (msg.type === "connect") {
    state = { connected: true, host: msg.host, port: msg.port };
    await browser.storage.local.set(state);
    await setWebRtcProtection(true);
    return { ok: true };
  }
  if (msg.type === "disconnect") {
    state.connected = false;
    await browser.storage.local.set({ connected: false });
    await setWebRtcProtection(false);
    return { ok: true };
  }
  if (msg.type === "status") {
    return { ok: true, ...state };
  }
  return { ok: false, error: "unknown message" };
});
