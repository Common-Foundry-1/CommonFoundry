import { Bell, Download, EyeOff, LockKeyhole, Monitor, Moon, Sun, Upload } from "lucide-react";
import { useState } from "react";

import { openWalletExtrasFile, saveWalletExtrasFile } from "../api/desktopClient";
import { usesEmbeddedNode } from "../api/nodeClient";
import { AUTO_LOCK_CHOICES, useUiSettings, type AutoLockMinutes, type ThemeChoice } from "../hooks/useUiSettings";
import { useWalletExtras } from "../hooks/useWalletExtras";
import type { WalletCustodyStatus } from "../types";

interface SettingsViewProps {
  custody: WalletCustodyStatus | null;
  onViewNetwork: () => void;
}

const THEME_CHOICES: { value: ThemeChoice; label: string; icon: typeof Sun }[] = [
  { value: "system", label: "Match system", icon: Monitor },
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
];

function plural(count: number, word: string) {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

export function SettingsView({ custody, onViewNetwork }: SettingsViewProps) {
  const { settings, update, saveError } = useUiSettings();
  const extras = useWalletExtras();
  const [fileBusy, setFileBusy] = useState(false);
  const [fileMessage, setFileMessage] = useState<{ text: string; error?: boolean } | null>(null);
  const lockable = usesEmbeddedNode && custody?.storage === "encrypted";

  const exportExtras = async () => {
    setFileBusy(true);
    setFileMessage(null);
    try {
      const saved = await saveWalletExtrasFile(extras.exportText());
      if (saved) setFileMessage({ text: `Saved ${plural(extras.contacts.length, "address")} and ${plural(Object.keys(extras.notes).length, "note")}.` });
    } catch (cause) {
      setFileMessage({ text: cause instanceof Error ? cause.message : "The file could not be saved.", error: true });
    } finally {
      setFileBusy(false);
    }
  };

  const importExtras = async () => {
    setFileBusy(true);
    setFileMessage(null);
    try {
      const text = await openWalletExtrasFile();
      if (text === null) return;
      const summary = extras.importText(text);
      const changes = [
        summary.contactsAdded ? `added ${plural(summary.contactsAdded, "address")}` : null,
        summary.contactsRenamed ? `renamed ${plural(summary.contactsRenamed, "address")}` : null,
        summary.notesAdded ? `added ${plural(summary.notesAdded, "note")}` : null,
      ].filter(Boolean);
      setFileMessage({ text: changes.length ? `Imported: ${changes.join(", ")}.` : "Nothing new in that file: everything in it is already here." });
    } catch (cause) {
      setFileMessage({ text: cause instanceof Error ? cause.message : "The file could not be imported.", error: true });
    } finally {
      setFileBusy(false);
    }
  };

  return (
    <div className="settings-layout">
      <section className="activity-card settings-card">
        <div className="section-heading">
          <div>
            <span>This computer</span>
            <h2>Appearance and privacy</h2>
          </div>
        </div>

        <fieldset className="settings-group">
          <legend><Sun aria-hidden="true" size={16} /> Theme</legend>
          <div className="segmented-control" role="radiogroup" aria-label="Theme">
            {THEME_CHOICES.map(({ value, label, icon: Icon }) => (
              <label key={value} className={settings.theme === value ? "is-active" : ""}>
                <input
                  type="radio"
                  name="theme"
                  value={value}
                  checked={settings.theme === value}
                  onChange={() => update({ theme: value })}
                />
                <Icon aria-hidden="true" size={15} /> {label}
              </label>
            ))}
          </div>
        </fieldset>

        <fieldset className="settings-group">
          <legend><EyeOff aria-hidden="true" size={16} /> Privacy</legend>
          <label className="settings-toggle">
            <input type="checkbox" checked={settings.hideBalances} onChange={(event) => update({ hideBalances: event.target.checked })} />
            <span>
              <strong>Hide balances</strong>
              <small>Shows •••••• instead of amounts on Overview and in transactions, for screen sharing. The eye button at the top does the same.</small>
            </span>
          </label>
        </fieldset>

        <fieldset className="settings-group">
          <legend><LockKeyhole aria-hidden="true" size={16} /> Lock when idle</legend>
          <label className="settings-select" htmlFor="auto-lock-minutes">
            <span>Lock the wallet after</span>
            <select
              id="auto-lock-minutes"
              value={settings.autoLockMinutes}
              onChange={(event) => update({ autoLockMinutes: Number(event.target.value) as AutoLockMinutes })}
              disabled={!lockable}
            >
              {AUTO_LOCK_CHOICES.map((minutes) => (
                <option key={minutes} value={minutes}>{minutes === 0 ? "Never" : `${minutes} minutes without use`}</option>
              ))}
            </select>
          </label>
          <small className="settings-note">
            {!usesEmbeddedNode
              ? "Available in the installed wallet only."
              : !lockable
                ? "Encrypt this wallet from Wallet security first; only an encrypted wallet can be locked."
                : "Locking stops the built-in node, so syncing pauses until you unlock with your passphrase. The wallet does not lock itself while mining runs."}
          </small>
        </fieldset>

        <fieldset className="settings-group">
          <legend><Bell aria-hidden="true" size={16} /> Notifications</legend>
          <label className="settings-toggle">
            <input type="checkbox" checked={settings.notifyReceived} onChange={(event) => update({ notifyReceived: event.target.checked })} />
            <span><strong>Payment received</strong></span>
          </label>
          <label className="settings-toggle">
            <input type="checkbox" checked={settings.notifySent} onChange={(event) => update({ notifySent: event.target.checked })} />
            <span><strong>My payment was mined</strong></span>
          </label>
          <label className="settings-toggle">
            <input type="checkbox" checked={settings.notifyMatured} onChange={(event) => update({ notifyMatured: event.target.checked })} />
            <span><strong>Mined rewards became spendable</strong></span>
          </label>
          <small className="settings-note">
            {usesEmbeddedNode
              ? "Shown by your system while the wallet is in the background, and inside the wallet while you use it. Amounts are left out while balances are hidden."
              : "Shown inside the wallet window."}
          </small>
        </fieldset>
        {saveError ? <p className="form-error" role="alert">{saveError}</p> : null}
      </section>

      <aside className="hygiene-card settings-side">
        <span className="card-eyebrow">Keep a copy</span>
        <h2>Address book and notes</h2>
        <p>
          Saved addresses and private transaction notes stay on this computer. They are not in the encrypted
          wallet backup, so export them to a file to move them or keep a copy.
        </p>
        <dl className="utxo-counts">
          <div>
            <dt>Addresses</dt>
            <dd>{extras.contacts.length}</dd>
          </div>
          <div>
            <dt>Notes</dt>
            <dd>{Object.keys(extras.notes).length}</dd>
          </div>
        </dl>
        <div className="settings-file-actions">
          <button className="button-secondary wide" type="button" onClick={() => void exportExtras()} disabled={!extras.ready || fileBusy}>
            <Download aria-hidden="true" size={16} /> Export to file
          </button>
          <button className="button-secondary wide" type="button" onClick={() => void importExtras()} disabled={!extras.ready || fileBusy}>
            <Upload aria-hidden="true" size={16} /> Import from file
          </button>
        </div>
        <small className="settings-note">The file is plain text: anyone who opens it sees the names, addresses and notes. It holds no keys.</small>
        {fileMessage ? (
          <p className={fileMessage.error ? "form-error" : "form-help"} role={fileMessage.error ? "alert" : "status"}>{fileMessage.text}</p>
        ) : null}
        <button className="text-button settings-network-link" type="button" onClick={onViewNetwork}>
          Node, peers and updates are on the Network page
        </button>
      </aside>
    </div>
  );
}
