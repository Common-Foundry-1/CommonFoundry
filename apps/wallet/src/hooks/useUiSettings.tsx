import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

import { readStoredJson, writeStoredJson } from "../lib/localStore";

/** Display and comfort settings of this computer's wallet window. */

export type ThemeChoice = "system" | "light" | "dark";
export type AutoLockMinutes = 0 | 5 | 15 | 30 | 60;

export interface UiSettings {
  theme: ThemeChoice;
  hideBalances: boolean;
  /** 0 = never. */
  autoLockMinutes: AutoLockMinutes;
  notifyReceived: boolean;
  notifySent: boolean;
  notifyMatured: boolean;
}

export const AUTO_LOCK_CHOICES: AutoLockMinutes[] = [0, 5, 15, 30, 60];
export const MASKED_AMOUNT = "••••••";
const STORAGE_KEY = "cmfd:ui-settings:v1";
const THEMES: ThemeChoice[] = ["system", "light", "dark"];

export const DEFAULT_UI_SETTINGS: UiSettings = {
  theme: "system",
  hideBalances: false,
  autoLockMinutes: 0,
  notifyReceived: true,
  notifySent: true,
  notifyMatured: true,
};

export function readUiSettings(): UiSettings {
  const value = readStoredJson(STORAGE_KEY);
  if (!value || typeof value !== "object") return DEFAULT_UI_SETTINGS;
  const stored = value as Partial<UiSettings>;
  const flag = (key: "hideBalances" | "notifyReceived" | "notifySent" | "notifyMatured") =>
    typeof stored[key] === "boolean" ? stored[key] : DEFAULT_UI_SETTINGS[key];
  return {
    theme: THEMES.includes(stored.theme as ThemeChoice) ? stored.theme as ThemeChoice : DEFAULT_UI_SETTINGS.theme,
    hideBalances: flag("hideBalances"),
    autoLockMinutes: AUTO_LOCK_CHOICES.includes(stored.autoLockMinutes as AutoLockMinutes)
      ? stored.autoLockMinutes as AutoLockMinutes
      : DEFAULT_UI_SETTINGS.autoLockMinutes,
    notifyReceived: flag("notifyReceived"),
    notifySent: flag("notifySent"),
    notifyMatured: flag("notifyMatured"),
  };
}

function systemPrefersDark(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches;
}

/** Sets the page's light or dark palette for a choice. */
export function applyTheme(choice: ThemeChoice): void {
  const dark = choice === "dark" || (choice === "system" && systemPrefersDark());
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  document.documentElement.style.colorScheme = dark ? "dark" : "light";
}

interface UiSettingsValue {
  settings: UiSettings;
  update: (change: Partial<UiSettings>) => void;
  /** Why the last change could not be saved, if it could not. */
  saveError: string | null;
}

const UiSettingsContext = createContext<UiSettingsValue>({
  settings: DEFAULT_UI_SETTINGS,
  update: () => undefined,
  saveError: null,
});

export function useUiSettings(): UiSettingsValue {
  return useContext(UiSettingsContext);
}

/** Formats an amount, or hides it while balances are hidden. */
export function useAmountMask(): (text: string) => string {
  const { settings } = useUiSettings();
  return useCallback((text: string) => (settings.hideBalances ? MASKED_AMOUNT : text), [settings.hideBalances]);
}

export function UiSettingsProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<UiSettings>(readUiSettings);
  const [saveError, setSaveError] = useState<string | null>(null);

  const update = useCallback((change: Partial<UiSettings>) => {
    setSettings((current) => ({ ...current, ...change }));
  }, []);

  useEffect(() => {
    setSaveError(writeStoredJson(STORAGE_KEY, settings)
      ? null
      : "This computer refused to save the setting; it lasts until the wallet closes.");
  }, [settings]);

  useEffect(() => {
    applyTheme(settings.theme);
    if (settings.theme !== "system" || typeof window.matchMedia !== "function") return;
    const query = window.matchMedia("(prefers-color-scheme: dark)");
    const follow = () => applyTheme("system");
    query.addEventListener("change", follow);
    return () => query.removeEventListener("change", follow);
  }, [settings.theme]);

  const value = useMemo(() => ({ settings, update, saveError }), [saveError, settings, update]);
  return <UiSettingsContext.Provider value={value}>{children}</UiSettingsContext.Provider>;
}
