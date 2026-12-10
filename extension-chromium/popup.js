// HURRICANE VPN popup - shared by Chromium and Firefox builds.
const api = (typeof browser !== "undefined") ? browser : chrome;
const powerBtn = document.getElementById("power");
const statusEl = document.getElementById("status");
const hostEl = document.getElementById("host");
const portEl = document.getElementById("port");
let connected = false;

function render() {
  powerBtn.textContent = connected ? "DISCONNECT" : "CONNECT";
  powerBtn.classList.toggle("on", connected);
  statusEl.textContent = connected
    ? "Terhubung via " + hostEl.value + ":" + portEl.value
    : "Tidak terhubung";
  statusEl.style.color = connected ? "#4ade80" : "#fca5a5";
}

async function init() {
  try {
    const s = await api.runtime.sendMessage({ type: "status" });
    if (s && s.ok) {
      connected = !!s.connected;
      if (s.host) hostEl.value = s.host;
      if (s.port) portEl.value = s.port;
    }
  } catch (e) { /* background not ready */ }
  render();
}

powerBtn.addEventListener("click", async () => {
  powerBtn.disabled = true;
  try {
    const msg = connected
      ? { type: "disconnect" }
      : { type: "connect", host: hostEl.value.trim(), port: Number(portEl.value) };
    const r = await api.runtime.sendMessage(msg);
    if (r && r.ok) connected = !connected;
    else statusEl.textContent = "Gagal: " + ((r && r.error) || "tidak diketahui");
  } catch (e) {
    statusEl.textContent = "Gagal: " + e;
  }
  powerBtn.disabled = false;
  render();
});

init();
