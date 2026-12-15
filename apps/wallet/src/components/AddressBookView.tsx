import { ArrowUpFromLine, BookUser, Pencil, Plus, Search, Trash2 } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";

import { CONTACT_NAME_MAX, useWalletExtras, type Contact } from "../hooks/useWalletExtras";
import { addressErrorSentence, decode } from "../lib/addressCodec";
import { shortenHash } from "../lib/amount";
import { walletAddressHrp } from "../lib/walletAddress";
import type { WalletSnapshot } from "../types";
import { CopyButton } from "./CopyButton";
import { displayAddress } from "./TransactionDetailsDialog";

interface AddressBookViewProps {
  wallet: WalletSnapshot | null;
  onSend: (address: string) => void;
}

/** Recent payees from the wallet history that are not in the address book yet. */
export function recentRecipients(wallet: WalletSnapshot | null, saved: (address: string) => boolean, limit = 8): string[] {
  const seen = new Set<string>();
  const recent: string[] = [];
  for (const entry of wallet?.history ?? []) {
    const address = entry.counterparty;
    if (entry.kind !== "sent" || !address || address === wallet?.destination || seen.has(address)) continue;
    seen.add(address);
    if (saved(address)) continue;
    recent.push(address);
    if (recent.length >= limit) break;
  }
  return recent;
}

function readAddress(hrp: string, text: string): string | { error: string } {
  try {
    return decode(hrp, /^[0-9a-fA-F]{64}$/.test(text) ? text.toLowerCase() : text).hex;
  } catch (error) {
    return { error: addressErrorSentence(error) };
  }
}

export function AddressBookView({ wallet, onSend }: AddressBookViewProps) {
  const extras = useWalletExtras();
  const hrp = walletAddressHrp(wallet?.network);
  const [name, setName] = useState("");
  const [address, setAddress] = useState("");
  const [formError, setFormError] = useState<{ name?: string; address?: string }>({});
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editError, setEditError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
  const [savingRecent, setSavingRecent] = useState<string | null>(null);
  const [recentName, setRecentName] = useState("");
  const [recentError, setRecentError] = useState<string | null>(null);

  const recent = recentRecipients(wallet, (key) => extras.contactFor(key) !== undefined);
  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return extras.contacts;
    return extras.contacts.filter((contact) => contact.name.toLowerCase().includes(needle)
      || contact.address.includes(needle)
      || displayAddress(wallet?.network, contact.address).includes(needle));
  }, [extras.contacts, query, wallet?.network]);

  const addContact = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const errors: { name?: string; address?: string } = {};
    const key = readAddress(hrp, address.trim());
    if (typeof key !== "string") errors.address = key.error;
    else if (key === wallet?.destination) errors.address = "That is this wallet's own address.";
    else if (extras.contactFor(key)) errors.address = `Already saved as ${extras.contactFor(key)?.name}.`;
    if (!name.trim()) errors.name = "Enter a name.";
    if (errors.name || errors.address || typeof key !== "string") {
      setFormError(errors);
      return;
    }
    const failed = extras.saveContact(name, key);
    if (failed) {
      setFormError({ name: failed });
      return;
    }
    setName("");
    setAddress("");
    setFormError({});
  };

  const saveEdit = (event: FormEvent<HTMLFormElement>, contact: Contact) => {
    event.preventDefault();
    const failed = extras.saveContact(editName, contact.address);
    setEditError(failed);
    if (!failed) setEditing(null);
  };

  const saveRecent = (event: FormEvent<HTMLFormElement>, key: string) => {
    event.preventDefault();
    const failed = extras.saveContact(recentName, key);
    setRecentError(failed);
    if (!failed) {
      setSavingRecent(null);
      setRecentName("");
    }
  };

  return (
    <div className="address-book-layout">
      <section className="activity-card address-book-card">
        <div className="section-heading">
          <div>
            <span>Saved on this computer</span>
            <h2>Address book</h2>
          </div>
          <span className="record-count">{extras.contacts.length} saved</span>
        </div>

        {extras.contacts.length > 5 ? (
          <label className="search-field">
            <Search aria-hidden="true" size={15} />
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search names and addresses"
              aria-label="Search the address book"
            />
          </label>
        ) : null}

        {extras.contacts.length === 0 ? (
          <div className="empty-state">
            <BookUser className="empty-state-icon" aria-hidden="true" size={30} />
            <strong>No saved addresses yet</strong>
            <p>Save the addresses you pay often, then pick them by name when you send.</p>
          </div>
        ) : visible.length === 0 ? (
          <div className="empty-state compact"><strong>No address matches “{query.trim()}”</strong></div>
        ) : (
          <ul className="contact-list" aria-label="Saved addresses">
            {visible.map((contact) => {
              const shown = displayAddress(wallet?.network, contact.address);
              return (
                <li className="contact-row" key={contact.address}>
                  <span className="contact-avatar" aria-hidden="true">{contact.name.slice(0, 1).toUpperCase()}</span>
                  <div className="contact-main">
                    {editing === contact.address ? (
                      <form className="inline-form-row" onSubmit={(event) => saveEdit(event, contact)} noValidate>
                        <input
                          className="form-input compact"
                          value={editName}
                          maxLength={CONTACT_NAME_MAX}
                          onChange={(event) => { setEditName(event.target.value); setEditError(null); }}
                          aria-label={`New name for ${contact.name}`}
                          autoFocus
                        />
                        <button className="button-primary compact" type="submit">Save</button>
                        <button className="button-secondary compact" type="button" onClick={() => setEditing(null)}>Cancel</button>
                        {editError ? <p className="form-error" role="alert">{editError}</p> : null}
                      </form>
                    ) : (
                      <strong>{contact.name}</strong>
                    )}
                    <code title={shown}>{shortenHash(shown, 14, 10)}</code>
                  </div>
                  {confirmDelete === contact.address ? (
                    <div className="contact-actions contact-confirm" role="group" aria-label={`Delete ${contact.name}?`}>
                      <span>Delete?</span>
                      <button className="button-danger compact" type="button" onClick={() => { extras.removeContact(contact.address); setConfirmDelete(null); }}>Delete</button>
                      <button className="button-secondary compact" type="button" onClick={() => setConfirmDelete(null)}>Keep</button>
                    </div>
                  ) : (
                    <div className="contact-actions">
                      <button className="button-secondary compact" type="button" onClick={() => onSend(contact.address)} disabled={!wallet}>
                        <ArrowUpFromLine aria-hidden="true" size={15} /> Send
                      </button>
                      <CopyButton text={shown} what={`${contact.name}'s address`} />
                      <button
                        className="button-icon"
                        type="button"
                        aria-label={`Rename ${contact.name}`}
                        title="Rename"
                        onClick={() => { setEditing(contact.address); setEditName(contact.name); setEditError(null); }}
                      >
                        <Pencil aria-hidden="true" size={15} />
                      </button>
                      <button
                        className="button-icon"
                        type="button"
                        aria-label={`Delete ${contact.name}`}
                        title="Delete"
                        onClick={() => setConfirmDelete(contact.address)}
                      >
                        <Trash2 aria-hidden="true" size={15} />
                      </button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <aside className="hygiene-card address-book-side">
        <form className="form-stack" onSubmit={addContact} noValidate>
          <span className="card-eyebrow">New address</span>
          <h2>Add to address book</h2>
          <div className="form-field">
            <label className="form-label" htmlFor="contact-name">Name</label>
            <input
              className="form-input"
              id="contact-name"
              value={name}
              maxLength={CONTACT_NAME_MAX}
              onChange={(event) => { setName(event.target.value); setFormError((current) => ({ ...current, name: undefined })); }}
              aria-invalid={Boolean(formError.name)}
              autoComplete="off"
              disabled={!extras.ready}
            />
            {formError.name ? <p className="form-error" role="alert">{formError.name}</p> : null}
          </div>
          <div className="form-field">
            <label className="form-label" htmlFor="contact-address">Address</label>
            <input
              className="form-input form-input-mono"
              id="contact-address"
              value={address}
              onChange={(event) => { setAddress(event.target.value); setFormError((current) => ({ ...current, address: undefined })); }}
              aria-invalid={Boolean(formError.address)}
              placeholder={`${hrp}1… or 64-character hex key`}
              autoComplete="off"
              spellCheck={false}
              disabled={!extras.ready}
            />
            {formError.address ? <p className="form-error" role="alert">{formError.address}</p> : null}
          </div>
          <button className="button-primary wide" type="submit" disabled={!extras.ready}>
            <Plus aria-hidden="true" size={17} /> Save address
          </button>
          {!extras.ready ? <small>Waiting for the wallet to connect.</small> : null}
        </form>

        {recent.length > 0 ? (
          <div className="recent-recipients">
            <span className="card-eyebrow">Recently paid · not saved</span>
            <ul aria-label="Recently paid addresses">
              {recent.map((key) => {
                const shown = displayAddress(wallet?.network, key);
                return (
                  <li key={key}>
                    {savingRecent === key ? (
                      <form className="inline-form-row" onSubmit={(event) => saveRecent(event, key)} noValidate>
                        <input
                          className="form-input compact"
                          value={recentName}
                          maxLength={CONTACT_NAME_MAX}
                          onChange={(event) => { setRecentName(event.target.value); setRecentError(null); }}
                          aria-label={`Name for ${shortenHash(shown, 10, 6)}`}
                          autoFocus
                        />
                        <button className="button-primary compact" type="submit">Save</button>
                        <button className="button-secondary compact" type="button" onClick={() => setSavingRecent(null)}>Cancel</button>
                        {recentError ? <p className="form-error" role="alert">{recentError}</p> : null}
                      </form>
                    ) : (
                      <>
                        <code title={shown}>{shortenHash(shown, 12, 8)}</code>
                        <button className="text-button" type="button" onClick={() => { setSavingRecent(key); setRecentName(""); setRecentError(null); }}>
                          Save
                        </button>
                      </>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        ) : null}
        <small className="address-book-note">The address book and notes stay on this computer. Export them from Settings to keep a copy.</small>
      </aside>
    </div>
  );
}
