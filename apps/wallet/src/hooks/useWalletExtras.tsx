import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import { readStoredJson, writeStoredJson } from "../lib/localStore";

/**
 * The address book and private transaction notes. Both stay on this computer
 * (this window's local storage): they are not part of the encrypted wallet
 * backup, so Settings can export them to a file and import that file again.
 */

export const CONTACT_NAME_MAX = 60;
export const NOTE_MAX = 200;
const CONTACTS_MAX = 1_000;
const NOTES_MAX = 5_000;
const HEX_KEY = /^[0-9a-f]{64}$/;
const EXPORT_FORMAT = "cmfd-wallet-extras";

export interface Contact {
  name: string;
  /** The key as 64 lowercase hex characters. */
  address: string;
  created_at: number;
}

export interface ImportSummary {
  contactsAdded: number;
  contactsRenamed: number;
  notesAdded: number;
}

export interface WalletExtras {
  /** False until the wallet and network are known; nothing is saved before. */
  ready: boolean;
  contacts: Contact[];
  notes: Record<string, string>;
  contactFor: (address: string | null | undefined) => Contact | undefined;
  /** Adds a contact or renames the one with this address. */
  saveContact: (name: string, address: string) => string | null;
  removeContact: (address: string) => void;
  setNote: (txid: string, note: string) => string | null;
  exportText: () => string;
  importText: (text: string) => ImportSummary;
}

const NOOP_EXTRAS: WalletExtras = {
  ready: false,
  contacts: [],
  notes: {},
  contactFor: () => undefined,
  saveContact: () => "The address book is not available yet.",
  removeContact: () => undefined,
  setNote: () => "Notes are not available yet.",
  exportText: () => "",
  importText: () => { throw new Error("The address book is not available yet."); },
};

const WalletExtrasContext = createContext<WalletExtras>(NOOP_EXTRAS);

export function useWalletExtras(): WalletExtras {
  return useContext(WalletExtrasContext);
}

function cleanName(name: string): string {
  return name.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
}

function readContacts(value: unknown): Contact[] {
  if (!Array.isArray(value)) return [];
  const contacts: Contact[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    if (!item || typeof item !== "object") continue;
    const { name, address, created_at: createdAt } = item as Partial<Contact>;
    if (typeof address !== "string" || !HEX_KEY.test(address) || seen.has(address)) continue;
    if (typeof name !== "string") continue;
    const clean = cleanName(name).slice(0, CONTACT_NAME_MAX);
    if (!clean) continue;
    seen.add(address);
    contacts.push({ name: clean, address, created_at: typeof createdAt === "number" && Number.isFinite(createdAt) ? createdAt : 0 });
    if (contacts.length >= CONTACTS_MAX) break;
  }
  return contacts;
}

function readNotes(value: unknown): Record<string, string> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  const notes: Record<string, string> = {};
  let count = 0;
  for (const [txid, note] of Object.entries(value as Record<string, unknown>)) {
    if (!HEX_KEY.test(txid) || typeof note !== "string") continue;
    const clean = note.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, NOTE_MAX);
    if (!clean) continue;
    notes[txid] = clean;
    if (++count >= NOTES_MAX) break;
  }
  return notes;
}

const byName = (left: Contact, right: Contact) => left.name.localeCompare(right.name, undefined, { sensitivity: "base" });

interface ProviderProps {
  /** The network's id (status.network_id); contacts are per network. */
  networkId: string | null;
  /** The wallet's key; notes are per wallet. */
  destination: string | null;
  children: ReactNode;
}

export function WalletExtrasProvider({ networkId, destination, children }: ProviderProps) {
  const contactsKey = networkId ? `cmfd:address-book:v1:${networkId}` : null;
  const notesKey = networkId && destination ? `cmfd:tx-notes:v1:${networkId}:${destination}` : null;
  const [contacts, setContacts] = useState<Contact[]>([]);
  const [notes, setNotes] = useState<Record<string, string>>({});

  useEffect(() => {
    setContacts(contactsKey ? readContacts(readStoredJson(contactsKey)).sort(byName) : []);
  }, [contactsKey]);
  useEffect(() => {
    setNotes(notesKey ? readNotes(readStoredJson(notesKey)) : {});
  }, [notesKey]);

  const storeContacts = useCallback((next: Contact[]): string | null => {
    if (!contactsKey) return "The address book is not available yet.";
    if (!writeStoredJson(contactsKey, next)) return "This computer refused to save the address book.";
    setContacts([...next].sort(byName));
    return null;
  }, [contactsKey]);

  const storeNotes = useCallback((next: Record<string, string>): string | null => {
    if (!notesKey) return "Notes are not available yet.";
    if (!writeStoredJson(notesKey, next)) return "This computer refused to save the note.";
    setNotes(next);
    return null;
  }, [notesKey]);

  const value = useMemo<WalletExtras>(() => {
    const index = new Map(contacts.map((contact) => [contact.address, contact]));
    const contactFor = (address: string | null | undefined) => (address ? index.get(address.toLowerCase()) : undefined);

    const saveContact = (name: string, address: string) => {
      const clean = cleanName(name);
      const key = address.toLowerCase();
      if (!clean) return "Enter a name.";
      if (clean.length > CONTACT_NAME_MAX) return `Use at most ${CONTACT_NAME_MAX} characters.`;
      if (!HEX_KEY.test(key)) return "That is not a wallet address.";
      const existing = index.get(key);
      if (!existing && contacts.length >= CONTACTS_MAX) return `The address book holds at most ${CONTACTS_MAX} addresses.`;
      const next = existing
        ? contacts.map((contact) => (contact.address === key ? { ...contact, name: clean } : contact))
        : [...contacts, { name: clean, address: key, created_at: Date.now() }];
      return storeContacts(next);
    };

    const removeContact = (address: string) => {
      storeContacts(contacts.filter((contact) => contact.address !== address.toLowerCase()));
    };

    const setNote = (txid: string, note: string) => {
      const clean = note.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
      if (clean.length > NOTE_MAX) return `Use at most ${NOTE_MAX} characters.`;
      if (!HEX_KEY.test(txid)) return "That is not a transaction id.";
      const next = { ...notes };
      if (clean) {
        if (!(txid in next) && Object.keys(next).length >= NOTES_MAX) return `At most ${NOTES_MAX} notes can be kept.`;
        next[txid] = clean;
      } else {
        delete next[txid];
      }
      return storeNotes(next);
    };

    const exportText = () => JSON.stringify({
      format: EXPORT_FORMAT,
      version: 1,
      network_id: networkId,
      exported_at: new Date().toISOString(),
      contacts: contacts.map(({ name, address }) => ({ name, address })),
      notes,
    }, null, 2);

    const importText = (text: string): ImportSummary => {
      let parsed: unknown;
      try { parsed = JSON.parse(text); } catch { throw new Error("That file is not an address book export."); }
      if (!parsed || typeof parsed !== "object") throw new Error("That file is not an address book export.");
      const file = parsed as Record<string, unknown>;
      if (file.format !== EXPORT_FORMAT || file.version !== 1) throw new Error("That file is not an address book export.");
      if (file.network_id !== networkId) throw new Error("That file was exported on another network. Import it in the wallet for that network.");

      const summary: ImportSummary = { contactsAdded: 0, contactsRenamed: 0, notesAdded: 0 };
      const merged = new Map(contacts.map((contact) => [contact.address, contact]));
      for (const contact of readContacts(file.contacts)) {
        const existing = merged.get(contact.address);
        if (!existing) {
          if (merged.size >= CONTACTS_MAX) break;
          merged.set(contact.address, { ...contact, created_at: Date.now() });
          summary.contactsAdded += 1;
        } else if (existing.name !== contact.name) {
          merged.set(contact.address, { ...existing, name: contact.name });
          summary.contactsRenamed += 1;
        }
      }
      const nextNotes = { ...notes };
      for (const [txid, note] of Object.entries(readNotes(file.notes))) {
        if (nextNotes[txid]) continue;
        if (Object.keys(nextNotes).length >= NOTES_MAX) break;
        nextNotes[txid] = note;
        summary.notesAdded += 1;
      }
      if (summary.contactsAdded || summary.contactsRenamed) {
        const failed = storeContacts([...merged.values()]);
        if (failed) throw new Error(failed);
      }
      if (summary.notesAdded) {
        const failed = storeNotes(nextNotes);
        if (failed) throw new Error(failed);
      }
      return summary;
    };

    return {
      ready: contactsKey !== null && notesKey !== null,
      contacts,
      notes,
      contactFor,
      saveContact,
      removeContact,
      setNote,
      exportText,
      importText,
    };
  }, [contacts, contactsKey, networkId, notes, notesKey, storeContacts, storeNotes]);

  return <WalletExtrasContext.Provider value={value}>{children}</WalletExtrasContext.Provider>;
}
