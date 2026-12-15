import { Check, Copy } from "lucide-react";
import { useEffect, useState } from "react";

interface CopyButtonProps {
  text: string;
  /** Names what is copied, e.g. "transaction ID". */
  what: string;
  className?: string;
  showLabel?: boolean;
}

/** Copies text to the clipboard and says so for a moment. */
export function CopyButton({ text, what, className = "button-icon copy-button", showLabel = false }: CopyButtonProps) {
  const [state, setState] = useState<"idle" | "copied" | "error">("idle");

  useEffect(() => {
    if (state === "idle") return;
    const timer = window.setTimeout(() => setState("idle"), 1_800);
    return () => window.clearTimeout(timer);
  }, [state]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("error");
    }
  };

  const label = state === "copied" ? "Copied" : state === "error" ? "Copy failed" : `Copy ${what}`;
  return (
    <button className={className} type="button" onClick={() => void copy()} aria-label={label} title={label} disabled={!text}>
      {state === "copied" ? <Check aria-hidden="true" size={15} /> : <Copy aria-hidden="true" size={15} />}
      {showLabel ? <span>{label}</span> : null}
    </button>
  );
}
