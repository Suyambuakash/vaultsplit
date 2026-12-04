import "./index.css";
import React, { useState, useEffect } from "react";
import { QRCodeSVG } from "qrcode.react";
import {
  randomScalar,
  splitSecretWithVSS,
  verifyShareVSS,
  rotateSharesProactive,
  reconstructSecret,
  encryptFileAES,
  decryptFileAES,
} from "./crypto/vaultCrypto";

const API = `http://${window.location.hostname}:8000/api`;

const ShieldIcon = () => (
  <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
    <path d="m9 12 2 2 4-4" />
  </svg>
);

const LockIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <rect x="3" y="11" width="18" height="11" rx="2" />
    <path d="M7 11V7a5 5 0 0 1 10 0v4" />
  </svg>
);

const KeyIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <circle cx="7.5" cy="15.5" r="5.5" />
    <path d="m21 2-9.6 9.6" />
    <path d="m15.5 7.5 3 3L22 7l-3-3" />
  </svg>
);

const RefreshIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" />
    <path d="M3 3v5h5" />
    <path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16" />
    <path d="M16 16h5v5" />
  </svg>
);

const UploadIcon = () => (
  <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#6366f1" strokeWidth="2">
    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
    <polyline points="17 8 12 3 7 8" />
    <line x1="12" y1="3" x2="12" y2="15" />
  </svg>
);

export default function App() {
  const [tab, setTab] = useState("create");
  const [vaults, setVaults] = useState([]);
  const [apiOnline, setApiOnline] = useState(false);
  const [nowTs, setNowTs] = useState(Math.floor(Date.now() / 1000));

  // Create Vault State
  const [title, setTitle] = useState("MCA Semester Exam Paper");
  const [file, setFile] = useState(null);
  const [fileHandle, setFileHandle] = useState(null);
  const [autoShred, setAutoShred] = useState(true);
  const [downloadedSet, setDownloadedSet] = useState(new Set());
  const [shredStatus, setShredStatus] = useState(null);

  const [threshold, setThreshold] = useState(3);
  const [totalShares, setTotalShares] = useState(5);
  const [policyMode, setPolicyMode] = useState("TIME_LOCK");
  const [delaySec, setDelaySec] = useState(30);
  const [isProcessing, setIsProcessing] = useState(false);
  const [sessionSecrets, setSessionSecrets] = useState({});
  const [activeCreatedId, setActiveCreatedId] = useState("");

  // Unlock State
  const [selectedVaultId, setSelectedVaultId] = useState("");
  const [reason, setReason] = useState("");
  const [uploadedShares, setUploadedShares] = useState([]);
  const [vssStatus, setVssStatus] = useState([]);
  const [unlockStatus, setUnlockStatus] = useState(null);

  // Audit State
  const [auditData, setAuditData] = useState(null);

  const fetchVaults = async () => {
    try {
      const res = await fetch(`${API}/vaults`);
      if (!res.ok) throw new Error();
      const data = await res.json();
      setVaults(data);
      setApiOnline(true);
      if (data.length && !selectedVaultId) setSelectedVaultId(data[0].id);
    } catch {
      setApiOnline(false);
    }
  };

  useEffect(() => {
    fetchVaults();
    const timer = setInterval(() => setNowTs(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(timer);
  }, []);

  const applyPreset = (preset) => {
    if (preset === "exam") {
      setTitle("University Semester Exam Question Paper");
      setThreshold(3);
      setTotalShares(5);
      setPolicyMode("TIME_LOCK");
      setDelaySec(30);
    } else if (preset === "hospital") {
      setTitle("Patient ICU Emergency Medical Record");
      setThreshold(2);
      setTotalShares(3);
      setPolicyMode("BREAK_GLASS");
      setDelaySec(0);
    } else if (preset === "whistleblower") {
      setTitle("Confidential Audit Evidence Locker");
      setThreshold(3);
      setTotalShares(5);
      setPolicyMode("DEAD_MAN");
      setDelaySec(25);
    } else if (preset === "backup") {
      setTitle("Production DB Disaster Recovery Key");
      setThreshold(3);
      setTotalShares(5);
      setPolicyMode("NORMAL");
      setDelaySec(0);
    }
  };

  // Pick local file using File System Access API (supports overwrite + delete!)
  const handlePickFile = async () => {
    if ("showOpenFilePicker" in window) {
      try {
        const [handle] = await window.showOpenFilePicker({ multiple: false });
        const pickedFile = await handle.getFile();
        setFileHandle(handle);
        setFile(pickedFile);
        setShredStatus(null);
        return;
      } catch (err) {
        if (err.name === "AbortError") return;
      }
    }
    // Fallback for browsers without showOpenFilePicker (e.g., Mobile/Firefox)
    document.getElementById("fallback-file-input").click();
  };

  const shredLocalOriginalFile = async (handle) => {
    try {
      const perm = await handle.queryPermission({ mode: "readwrite" });
      if (perm !== "granted") {
        const req = await handle.requestPermission({ mode: "readwrite" });
        if (req !== "granted") {
          setShredStatus({
            type: "warning",
            text: "Write permission denied. Please delete the local file manually.",
          });
          return;
        }
      }

      // Step 1: Crypto-Shredding (Overwrite original file with random bytes in 64KB chunks)
      const origFile = await handle.getFile();
      const writable = await handle.createWritable();
      const chunkBuf = new Uint8Array(65536);
      let remaining = origFile.size;
      while (remaining > 0) {
        crypto.getRandomValues(chunkBuf);
        const writeLen = Math.min(remaining, chunkBuf.length);
        await writable.write(chunkBuf.subarray(0, writeLen));
        remaining -= writeLen;
      }
      await writable.close();

      // Step 2: Permanently delete file from disk (bypasses Recycle Bin!)
      if (typeof handle.remove === "function") {
        await handle.remove();
        setShredStatus({
          type: "success",
          text: `All shares distributed! Original file '${origFile.name}' was overwritten & permanently deleted from your PC.`,
        });
        setFile(null);
        setFileHandle(null);
      } else {
        setShredStatus({
          type: "warning",
          text: `Original file '${origFile.name}' overwritten with random noise (remove() unsupported on this browser).`,
        });
      }
    } catch (err) {
      setShredStatus({
        type: "danger",
        text: `Auto-shred failed: ${err.message}`,
      });
    }
  };

  const handleCreate = async (e) => {
    e.preventDefault();
    if (!file) return alert("Please select a file to encrypt.");
    if (Number(threshold) > Number(totalShares)) {
      return alert("Threshold (K) cannot be greater than Total Trustees (N).");
    }

    setIsProcessing(true);
    setShredStatus(null);
    try {
      // Request readwrite permission right away during user gesture if Auto-Shred is ON
      if (autoShred && fileHandle && typeof fileHandle.requestPermission === "function") {
        const perm = await fileHandle.requestPermission({ mode: "readwrite" });
        if (perm !== "granted") {
          alert("Permission not granted for auto-delete; proceeding without deleting local copy.");
        }
      }

      const masterSecret = randomScalar();
      const { encryptedBlob, ivHex } = await encryptFileAES(file, masterSecret);
      const { shares, commitments } = splitSecretWithVSS(
        masterSecret,
        Number(threshold),
        Number(totalShares)
      );

      const fd = new FormData();
      fd.append("title", title);
      fd.append("filename", file.name);
      fd.append("mime_type", file.type || "application/octet-stream");
      fd.append("iv_hex", ivHex);
      fd.append("threshold", threshold);
      fd.append("total_shares", totalShares);
      fd.append("commitments_json", JSON.stringify(commitments));
      fd.append("policy_mode", policyMode);
      fd.append("unlock_delay_sec", policyMode === "TIME_LOCK" ? delaySec : 0);
      fd.append("inactivity_sec", policyMode === "DEAD_MAN" ? delaySec : 0);
      fd.append("encrypted_file", encryptedBlob, `${file.name}.vault`);

      const res = await fetch(`${API}/vaults`, { method: "POST", body: fd });
      if (!res.ok) throw new Error("Backend error");
      const data = await res.json();

      const formattedShares = shares.map((s) => ({
        ...s,
        vaultId: data.vault_id,
        epoch: 1,
      }));

      setSessionSecrets((prev) => ({
        ...prev,
        [data.vault_id]: {
          vaultId: data.vault_id,
          shares: formattedShares,
          commitments,
          threshold: Number(threshold),
        },
      }));
      setActiveCreatedId(data.vault_id);
      setSelectedVaultId(data.vault_id);
      setDownloadedSet(new Set());
      await fetchVaults();
    } catch {
      alert("Cannot reach FastAPI backend at port 8000. Make sure uvicorn is running!");
    } finally {
      setIsProcessing(false);
    }
  };

  const downloadShareFile = async (shareObj) => {
    const blob = new Blob([JSON.stringify(shareObj, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `vault_${shareObj.vaultId}_epoch${shareObj.epoch}_trustee${shareObj.x}.key.json`;
    a.click();

    // Track distribution & Auto-Shred original file once ALL N shares are downloaded
    const nextSet = new Set(downloadedSet);
    nextSet.add(shareObj.x);
    setDownloadedSet(nextSet);

    const activeVaultShares = sessionSecrets[shareObj.vaultId]?.shares?.length || 0;
    if (autoShred && fileHandle && activeVaultShares > 0 && nextSet.size === activeVaultShares) {
      await shredLocalOriginalFile(fileHandle);
    }
  };

  const handleShareFilesUpload = async (e) => {
    const files = Array.from(e.target.files);
    try {
      const parsed = await Promise.all(
        files.map(async (f) => {
          const obj = JSON.parse(await f.text());
          return { ...obj, fileName: f.name };
        })
      );
      setUploadedShares(parsed);
      setVssStatus([]);
      setUnlockStatus(null);
    } catch {
      setUnlockStatus({ type: "danger", text: "Invalid JSON file detected in share upload." });
    }
  };

  const handleUnlock = async () => {
    if (!selectedVaultId) return;
    if (uploadedShares.length === 0) {
      setUnlockStatus({ type: "warning", text: "Please upload trustee .key.json files first." });
      return;
    }

    setUnlockStatus(null);
    try {
      const metaRes = await fetch(
        `${API}/vaults/${selectedVaultId}/metadata?reason=${encodeURIComponent(reason)}`
      );
      const meta = await metaRes.json();
      if (!metaRes.ok) {
        setUnlockStatus({ type: "danger", text: `Policy Gate Blocked: ${meta.detail}` });
        return;
      }

      const checks = uploadedShares.map((s) => ({
        x: s.x,
        epoch: s.epoch,
        fileName: s.fileName,
        valid: s.vaultId === selectedVaultId && verifyShareVSS(s, meta.commitments),
      }));
      setVssStatus(checks);

      const validShares = uploadedShares.filter((_, idx) => checks[idx].valid);
      if (validShares.length < meta.threshold) {
        setUnlockStatus({
          type: "warning",
          text: `Quorum not met: Need ${meta.threshold} valid shares, got ${validShares.length} valid.`,
        });
        return;
      }

      const recoveredSecret = reconstructSecret(validShares.slice(0, meta.threshold));
      const blobRes = await fetch(`${API}/vaults/${selectedVaultId}/blob`);
      const encBuffer = await blobRes.arrayBuffer();

      const plainBuffer = await decryptFileAES(encBuffer, meta.iv_hex, recoveredSecret);
      const outBlob = new Blob([plainBuffer], { type: meta.mime_type });
      const url = URL.createObjectURL(outBlob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `UNLOCKED_${meta.filename}`;
      a.click();
      setUnlockStatus({
        type: "success",
        text: `Success! Quorum (${meta.threshold}/${validShares.length}) verified and '${meta.filename}' decrypted locally in browser.`,
      });
    } catch {
      setUnlockStatus({ type: "danger", text: "Decryption failed or backend unreachable." });
    }
  };

  const handleRotate = async () => {
    const active = sessionSecrets[selectedVaultId];
    if (!active) {
      alert("Create this vault in the current session to demonstrate live Proactive Share Rotation.");
      return;
    }
    const { newShares, newCommitments } = rotateSharesProactive(
      active.shares,
      active.commitments,
      active.threshold
    );

    const res = await fetch(`${API}/vaults/${selectedVaultId}/rotate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ new_commitments: newCommitments }),
    });
    const data = await res.json();

    const updated = newShares.map((s) => ({ ...s, vaultId: selectedVaultId }));
    setSessionSecrets((prev) => ({
      ...prev,
      [selectedVaultId]: { ...active, shares: updated, commitments: newCommitments },
    }));
    setActiveCreatedId(selectedVaultId);
    await fetchVaults();
    await loadAudit(selectedVaultId);
    alert(`Rotated to Epoch ${data.new_epoch}. Download the new shares; previous Epoch shares are now invalid!`);
  };

  const loadAudit = async (vId = selectedVaultId) => {
    if (!vId) return;
    try {
      const res = await fetch(`${API}/vaults/${vId}/audit`);
      setAuditData(await res.json());
    } catch {
      setAuditData(null);
    }
  };

  const selectedVault = vaults.find((v) => v.id === selectedVaultId);
  const activeCreation = sessionSecrets[activeCreatedId];

  const getTimerBadge = (v) => {
    if (!v) return null;
    if (v.policy_mode === "TIME_LOCK") {
      const rem = v.unlock_at_ts - nowTs;
      return rem > 0 ? (
        <span className="badge badge-amber">Locked: {rem}s left</span>
      ) : (
        <span className="badge badge-green">Time-Lock Elapsed</span>
      );
    }
    if (v.policy_mode === "DEAD_MAN") {
      const rem = v.inactivity_sec - (nowTs - v.last_heartbeat_ts);
      return rem > 0 ? (
        <span className="badge badge-indigo">Creator Alive ({rem}s)</span>
      ) : (
        <span className="badge badge-red">Switch Triggered</span>
      );
    }
    if (v.policy_mode === "BREAK_GLASS") {
      return <span className="badge badge-red">Break-Glass Audited</span>;
    }
    return <span className="badge badge-green">Normal Quorum</span>;
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldIcon />
          </div>
          <div>
            <div className="brand-title">VaultSplit</div>
            <div className="brand-sub">Zero-Knowledge AES-256-GCM + secp256k1 Feldman VSS</div>
          </div>
        </div>
        <div className="status-pill">
          <span className={`dot ${apiOnline ? "online" : "offline"}`} />
          {apiOnline ? "FastAPI Policy Engine: Online" : "Backend Offline (Port 8000)"}
        </div>
      </header>

      <nav className="tabs-bar">
        <button className={`tab-btn ${tab === "create" ? "active" : ""}`} onClick={() => setTab("create")}>
          <LockIcon /> 1. Create Vault & Split Key
        </button>
        <button className={`tab-btn ${tab === "unlock" ? "active" : ""}`} onClick={() => setTab("unlock")}>
          <KeyIcon /> 2. Unlock & Verify Shares
        </button>
        <button
          className={`tab-btn ${tab === "audit" ? "active" : ""}`}
          onClick={() => {
            setTab("audit");
            loadAudit();
          }}
        >
          <RefreshIcon /> 3. Rotate Shares & Audit Chain
        </button>
      </nav>

      {tab === "create" && (
        <div className="grid-2">
          <div className="card">
            <div className="card-header">
              <div className="card-title">Create Encrypted Threshold Vault</div>
              <span className="badge badge-indigo">Client-Side Crypto</span>
            </div>

            <div className="presets-row">
              <button type="button" className="preset-chip" onClick={() => applyPreset("exam")}>
                Preset: Exam Paper (Time-Lock)
              </button>
              <button type="button" className="preset-chip" onClick={() => applyPreset("hospital")}>
                Preset: Hospital ICU (Break-Glass)
              </button>
              <button type="button" className="preset-chip" onClick={() => applyPreset("whistleblower")}>
                Preset: Evidence (Dead-Man Switch)
              </button>
              <button type="button" className="preset-chip" onClick={() => applyPreset("backup")}>
                Preset: DB Backup (Normal)
              </button>
            </div>

            <form className="form-stack" onSubmit={handleCreate}>
              <div className="field">
                <label>Vault Title</label>
                <input className="input" value={title} onChange={(e) => setTitle(e.target.value)} required />
              </div>

              <div className="field">
                <label>Confidential Document / Payload</label>
                <div className="dropzone" onClick={handlePickFile}>
                  <UploadIcon />
                  <span className="dropzone-main">
                    {file ? file.name : "Click to select PDF, ZIP, Image, or Text file"}
                  </span>
                  <span className="dropzone-sub">
                    {file
                      ? `${(file.size / 1024).toFixed(1)} KB - ${fileHandle ? "Shred-Capable Handle Active" : "Read-Only Mode"}`
                      : "Server never sees the plaintext file or master key"}
                  </span>
                  <input
                    id="fallback-file-input"
                    type="file"
                    onChange={(e) => {
                      setFileHandle(null);
                      setFile(e.target.files[0]);
                    }}
                  />
                </div>
              </div>

              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 10,
                  fontSize: "0.82rem",
                  color: "#cbd5e1",
                  cursor: "pointer",
                  background: "rgba(239, 68, 68, 0.08)",
                  padding: "10px 12px",
                  borderRadius: 10,
                  border: "1px solid rgba(239, 68, 68, 0.25)",
                }}
              >
                <input
                  type="checkbox"
                  checked={autoShred}
                  onChange={(e) => setAutoShred(e.target.checked)}
                />
                <span>
                  <strong>Auto-Shred Local Original:</strong> Overwrite & permanently delete original file from this PC once all N shares are downloaded
                </span>
              </label>

              <div className="form-row">
                <div className="field">
                  <label>Minimum Quorum (K)</label>
                  <input
                    className="input"
                    type="number"
                    min="2"
                    max="10"
                    value={threshold}
                    onChange={(e) => setThreshold(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label>Total Trustees (N)</label>
                  <input
                    className="input"
                    type="number"
                    min="2"
                    max="10"
                    value={totalShares}
                    onChange={(e) => setTotalShares(e.target.value)}
                  />
                </div>
              </div>

              <div className="form-row">
                <div className="field">
                  <label>Server Policy Gate</label>
                  <select className="select" value={policyMode} onChange={(e) => setPolicyMode(e.target.value)}>
                    <option value="NORMAL">Normal Quorum</option>
                    <option value="TIME_LOCK">Time-Lock (Exam / Tender)</option>
                    <option value="DEAD_MAN">Dead-Man Switch (Whistleblower)</option>
                    <option value="BREAK_GLASS">Hospital Break-Glass (Logged)</option>
                  </select>
                </div>
                {(policyMode === "TIME_LOCK" || policyMode === "DEAD_MAN") && (
                  <div className="field">
                    <label>
                      {policyMode === "TIME_LOCK" ? "Unlock Delay (Seconds)" : "Inactivity Trigger (Seconds)"}
                    </label>
                    <input
                      className="input"
                      type="number"
                      min="5"
                      value={delaySec}
                      onChange={(e) => setDelaySec(e.target.value)}
                    />
                  </div>
                )}
              </div>

              <button type="submit" className="btn btn-primary" disabled={isProcessing}>
                {isProcessing ? "Encrypting & Computing Commitments..." : "Encrypt Locally & Generate Shares"}
              </button>
            </form>
          </div>

          <div className="card">
            <div className="card-header">
              <div className="card-title">How Zero-Knowledge + Shredding Works</div>
            </div>
            <div className="info-box">
              <div className="info-step">
                <span className="step-num">1</span>
                <span>Browser encrypts your file with AES-256-GCM and splits the key across secp256k1 Feldman VSS.</span>
              </div>
              <div className="info-step">
                <span className="step-num">2</span>
                <span>All N trustees download their .key.json share cards (tracked in real time below).</span>
              </div>
              <div className="info-step">
                <span className="step-num">3</span>
                <span>Once N/N shares are distributed, the original local file is overwritten with random bytes & deleted from disk!</span>
              </div>
              <div className="info-step">
                <span className="step-num">4</span>
                <span>The file can now ONLY be recovered when K shareholders reunite in Tab 2.</span>
              </div>
            </div>

            {shredStatus && <div className={`alert alert-${shredStatus.type}`}>{shredStatus.text}</div>}

            {activeCreation && (
              <div style={{ marginTop: 22 }}>
                <div className="card-header" style={{ marginBottom: 10 }}>
                  <div className="card-title">Generated Trustee Shares</div>
                  <span className="badge badge-indigo">
                    Distributed: {downloadedSet.size} / {activeCreation.shares.length}
                  </span>
                </div>
                <div className="shares-grid">
                  {activeCreation.shares.map((s) => {
                    const isDone = downloadedSet.has(s.x);
                    return (
                      <div key={s.x} className="share-card">
                        <div style={{ display: "flex", justifyContent: "space-between", width: "100%" }}>
                          <span className={`badge ${isDone ? "badge-green" : "badge-indigo"}`}>
                            Trustee #{s.x} {isDone ? "(Sent)" : ""}
                          </span>
                          <span className="mono">Ep.{s.epoch}</span>
                        </div>
                        <div className="qr-frame">
                          <QRCodeSVG value={JSON.stringify(s)} size={105} />
                        </div>
                        <span className="mono">0x{s.y.slice(0, 8)}...{s.y.slice(-6)}</span>
                        <button
                          type="button"
                          className={`btn btn-sm ${isDone ? "btn-success" : "btn-ghost"}`}
                          style={{ width: "100%" }}
                          onClick={() => downloadShareFile(s)}
                        >
                          {isDone ? "Downloaded" : "Download .key.json"}
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "unlock" && (
        <div className="grid-2">
          <div className="card">
            <div className="card-header">
              <div className="card-title">Policy Gate & Quorum Reconstruction</div>
              {selectedVault && getTimerBadge(selectedVault)}
            </div>

            <div className="form-stack">
              <div className="field">
                <label>Select Target Vault</label>
                <select
                  className="select"
                  value={selectedVaultId}
                  onChange={(e) => {
                    setSelectedVaultId(e.target.value);
                    setVssStatus([]);
                    setUnlockStatus(null);
                  }}
                >
                  {vaults.length === 0 && <option value="">No vaults created yet</option>}
                  {vaults.map((v) => (
                    <option key={v.id} value={v.id}>
                      {v.title} (ID: {v.id}) - {v.policy_mode} [K={v.threshold}/{v.total_shares}, Ep.{v.epoch}]
                    </option>
                  ))}
                </select>
              </div>

              {selectedVault?.policy_mode === "BREAK_GLASS" && (
                <div className="field">
                  <label>Emergency Break-Glass Reason (Required for Audit)</label>
                  <input
                    className="input"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="e.g., Patient admitted unconscious in ICU Ward 4"
                  />
                </div>
              )}

              <div className="field">
                <label>Upload Trustee Shares (.key.json files)</label>
                <label className="dropzone">
                  <UploadIcon />
                  <span className="dropzone-main">
                    {uploadedShares.length > 0
                      ? `${uploadedShares.length} share file(s) staged for verification`
                      : "Select multiple .key.json files together"}
                  </span>
                  <span className="dropzone-sub">
                    Tip: Try editing 1 character in a .key.json file to test Feldman VSS tamper detection
                  </span>
                  <input type="file" multiple accept=".json" onChange={handleShareFilesUpload} />
                </label>
              </div>

              <div style={{ display: "flex", gap: 10 }}>
                <button type="button" className="btn btn-success" style={{ flex: 1 }} onClick={handleUnlock}>
                  Verify Policy & Decrypt File
                </button>
                {uploadedShares.length > 0 && (
                  <button
                    type="button"
                    className="btn btn-ghost"
                    onClick={() => {
                      setUploadedShares([]);
                      setVssStatus([]);
                      setUnlockStatus(null);
                    }}
                  >
                    Clear
                  </button>
                )}
              </div>

              {unlockStatus && <div className={`alert alert-${unlockStatus.type}`}>{unlockStatus.text}</div>}
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <div className="card-title">Feldman VSS Share Verification Matrix</div>
              <span className="badge badge-indigo">Zero-Knowledge Check</span>
            </div>
            <p className="card-desc">
              Each trustee share is mathematically checked against secp256k1 commitments (y*G == Sum x^k * C_k)
              before Lagrange interpolation runs.
            </p>

            {vssStatus.length === 0 ? (
              <div className="info-box">
                <span className="dropzone-sub">
                  Upload shares and click "Verify Policy & Decrypt File" to inspect individual share authenticity here.
                </span>
              </div>
            ) : (
              <div className="verify-list">
                {vssStatus.map((c, idx) => (
                  <div key={idx} className="verify-item">
                    <div>
                      <strong>Trustee #{c.x || "?"}</strong>{" "}
                      <span className="mono">(Epoch {c.epoch || "?"})</span>
                      <div className="dropzone-sub">{c.fileName}</div>
                    </div>
                    {c.valid ? (
                      <span className="badge badge-green">Valid Share</span>
                    ) : (
                      <span className="badge badge-red">Fake / Revoked</span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "audit" && (
        <div className="form-stack">
          <div className="card">
            <div className="card-header">
              <div className="card-title">Vault Controls & Proactive Share Rotation</div>
              {selectedVault && <span className="badge badge-indigo">Current Epoch: {selectedVault.epoch}</span>}
            </div>

            <div className="form-row" style={{ alignItems: "end" }}>
              <div className="field">
                <label>Inspect Vault</label>
                <select
                  className="select"
                  value={selectedVaultId}
                  onChange={(e) => {
                    setSelectedVaultId(e.target.value);
                    loadAudit(e.target.value);
                  }}
                >
                  {vaults.map((v) => (
                    <option key={v.id} value={v.id}>
                      {v.title} ({v.id}) - Epoch {v.epoch}
                    </option>
                  ))}
                </select>
              </div>
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                <button type="button" className="btn btn-warning" onClick={handleRotate}>
                  <RefreshIcon /> Rotate Shares (g(0)=0)
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => fetch(`${API}/vaults/${selectedVaultId}/heartbeat`, { method: "POST" }).then(() => { fetchVaults(); loadAudit(); })}
                >
                  Send Creator Heartbeat
                </button>
                <button type="button" className="btn btn-ghost" onClick={() => loadAudit()}>
                  Refresh Log
                </button>
              </div>
            </div>

            {activeCreation && activeCreation.vaultId === selectedVaultId && (
              <div style={{ marginTop: 20 }}>
                <span className="badge badge-amber">
                  Updated Shares for Epoch {activeCreation.shares[0]?.epoch} (Download these; old shares are now dead!)
                </span>
                <div className="shares-grid">
                  {activeCreation.shares.map((s) => (
                    <div key={s.x} className="share-card">
                      <strong>Trustee #{s.x} (Epoch {s.epoch})</strong>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        style={{ width: "100%" }}
                        onClick={() => downloadShareFile(s)}
                      >
                        Download New .key.json
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="card">
            <div className="card-header">
              <div className="card-title">Tamper-Evident SHA-256 Audit Ledger</div>
              {auditData && (
                <span className={`badge ${auditData.chain_intact ? "badge-green" : "badge-red"}`}>
                  {auditData.chain_intact ? "Hash Chain Verified: Intact" : "Chain Tampered!"}
                </span>
              )}
            </div>

            {!auditData || auditData.logs.length === 0 ? (
              <p className="dropzone-sub">Select a vault to inspect its cryptographic audit chain.</p>
            ) : (
              <div style={{ overflowX: "auto" }}>
                <table className="audit-table">
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>Action</th>
                      <th>Actor</th>
                      <th>Details</th>
                      <th>Time</th>
                      <th>SHA-256 Entry Hash</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditData.logs.map((l) => (
                      <tr key={l.id}>
                        <td>{l.id}</td>
                        <td><span className="badge badge-indigo">{l.action}</span></td>
                        <td>{l.actor}</td>
                        <td>{l.details}</td>
                        <td className="mono">{new Date(l.timestamp_ts * 1000).toLocaleTimeString()}</td>
                        <td className="mono">{l.entry_hash}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}