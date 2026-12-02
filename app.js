import {
  createDecryptStream,
  createEncryptStream,
  streamToUint8Array,
} from "./crypto.js";

const tabEncrypt = document.getElementById("tab-encrypt");
const tabDecrypt = document.getElementById("tab-decrypt");
const form = document.getElementById("crypto-form");
const dropZone = document.getElementById("drop-zone");
const fileInput = document.getElementById("file-input");
const dropTitle = document.getElementById("drop-title");
const fileMeta = document.getElementById("file-meta");
const passphraseInput = document.getElementById("passphrase");
const togglePassBtn = document.getElementById("toggle-pass");
const encryptOptions = document.getElementById("encrypt-options");
const gzipToggle = document.getElementById("gzip-toggle");
const submitBtn = document.getElementById("submit-btn");
const progressWrap = document.getElementById("progress-wrap");
const progressLabel = document.getElementById("progress-label");
const progressPct = document.getElementById("progress-pct");
const progressBar = document.getElementById("progress-bar");
const statusMsg = document.getElementById("status-msg");

let mode = "encrypt";
let selectedFile = null;
let isBusy = false;

function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** i;
  return `${value.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function setMode(nextMode) {
  mode = nextMode;
  const isEncrypt = mode === "encrypt";
  tabEncrypt.classList.toggle("active", isEncrypt);
  tabEncrypt.setAttribute("aria-selected", String(isEncrypt));
  tabDecrypt.classList.toggle("active", !isEncrypt);
  tabDecrypt.setAttribute("aria-selected", String(!isEncrypt));
  encryptOptions.classList.toggle("hidden", !isEncrypt);
  updateSubmitState();
}

function updateSubmitState() {
  submitBtn.textContent =
    mode === "encrypt" ? "Encrypt & Download" : "Decrypt & Download";
  submitBtn.disabled =
    isBusy || !selectedFile || passphraseInput.value.length === 0;
}

function setStatus(type, message) {
  statusMsg.className = `status ${type}`;
  statusMsg.textContent = message;
  statusMsg.classList.remove("hidden");
}

function clearStatus() {
  statusMsg.className = "status hidden";
  statusMsg.textContent = "";
}

function updateProgress(processed, total) {
  const pct = total > 0 ? Math.min(100, Math.round((processed / total) * 100)) : 100;
  progressBar.style.width = `${pct}%`;
  progressPct.textContent = `${pct}%`;
  progressLabel.textContent = `${formatBytes(processed)} / ${formatBytes(total)}`;
}

function selectFile(file) {
  if (!file) return;
  selectedFile = file;
  dropTitle.textContent = file.name;
  fileMeta.textContent = `${formatBytes(file.size)} • Ready to ${
    file.name.endsWith(".enc") ? "decrypt" : mode
  }`;
  if (file.name.endsWith(".enc")) {
    setMode("decrypt");
  }
  clearStatus();
  updateSubmitState();
}

function downloadBlob(bytes, filename) {
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function resetState() {
  selectedFile = null;
  fileInput.value = "";
  dropTitle.innerHTML =
    'Drop a file here, or <span class="link">select from disk</span>';
  fileMeta.textContent = "Streamed in 64 KiB authenticated chunks";
  passphraseInput.value = "";
  passphraseInput.type = "password";
  togglePassBtn.textContent = "Show";
  progressWrap.classList.add("hidden");
  progressBar.style.width = "0%";
  clearStatus();
}

tabEncrypt.addEventListener("click", () => {
  if (mode !== "encrypt") resetState();
  setMode("encrypt");
});
tabDecrypt.addEventListener("click", () => {
  if (mode !== "decrypt") resetState();
  setMode("decrypt");
});

dropZone.addEventListener("click", () => fileInput.click());
dropZone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    fileInput.click();
  }
});

fileInput.addEventListener("change", () => {
  selectFile(fileInput.files[0]);
});

dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("dragover");
});

dropZone.addEventListener("dragleave", () => {
  dropZone.classList.remove("dragover");
});

dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("dragover");
  selectFile(e.dataTransfer.files[0]);
});

passphraseInput.addEventListener("input", updateSubmitState);

togglePassBtn.addEventListener("click", () => {
  const show = passphraseInput.type === "password";
  passphraseInput.type = show ? "text" : "password";
  togglePassBtn.textContent = show ? "Hide" : "Show";
});

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!selectedFile || !passphraseInput.value || isBusy) return;

  isBusy = true;
  clearStatus();
  progressWrap.classList.remove("hidden");
  updateProgress(0, selectedFile.size);
  updateSubmitState();

  const passphrase = passphraseInput.value;
  passphraseInput.value = "";
  passphraseInput.type = "password";
  togglePassBtn.textContent = "Show";
  const startedAt = performance.now();

  try {
    const inputStream = selectedFile.stream();
    if (mode === "encrypt") {
      const encryptedStream = createEncryptStream(inputStream, passphrase, {
        gzip: gzipToggle.checked,
        onProgress: (bytes) => updateProgress(bytes, selectedFile.size),
      });
      const output = await streamToUint8Array(encryptedStream);
      const outName = `${selectedFile.name}.enc`;
      updateProgress(selectedFile.size, selectedFile.size);
      downloadBlob(output, outName);
      const ms = Math.round(performance.now() - startedAt);
      setStatus(
        "success",
        `Encrypted "${selectedFile.name}" (${formatBytes(output.byteLength)}) in ${ms} ms.`
      );
    } else {
      let wasGzipped = false;
      const decryptedStream = createDecryptStream(inputStream, passphrase, {
        onHeader: (info) => {
          wasGzipped = info.gzip;
        },
        onProgress: (bytes) => updateProgress(bytes, selectedFile.size),
      });
      const output = await streamToUint8Array(decryptedStream);
      const outName = selectedFile.name.endsWith(".enc")
        ? selectedFile.name.slice(0, -4) || "decrypted.bin"
        : `${selectedFile.name}.dec`;
      updateProgress(selectedFile.size, selectedFile.size);
      downloadBlob(output, outName);
      const ms = Math.round(performance.now() - startedAt);
      setStatus(
        "success",
        `Decrypted "${outName}" (${formatBytes(output.byteLength)}${
          wasGzipped ? ", gunzipped" : ""
        }) in ${ms} ms.`
      );
    }
  } catch (err) {
    setStatus("error", err?.message || "Operation failed.");
  } finally {
    isBusy = false;
    updateSubmitState();
  }
});

if ("serviceWorker" in navigator) {
  navigator.serviceWorker.register("./sw.js").catch(() => {});
}
