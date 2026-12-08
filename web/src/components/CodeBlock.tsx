"use client";

import { useRef, useState, type ReactNode } from "react";

import { ScrollX } from "./ScrollX";

/** Code on a grey panel, no syntax colours, with a copy button. */
export function CodeBlock({ children, label = "Code", className = "" }: { children: ReactNode; label?: string; className?: string }) {
  const ref = useRef<HTMLPreElement>(null);
  const [copied, setCopied] = useState(false);

  async function copy() {
    const text = ref.current?.innerText ?? "";
    try {
      await navigator.clipboard.writeText(text.replace(/\n$/, ""));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className={`group relative my-5 rounded-field bg-panel ${className}`}>
      <ScrollX label={label}>
        <pre ref={ref} className="px-5 py-4 pr-20 font-mono text-[13.5px] leading-[1.6] tracking-normal">
          {children}
        </pre>
      </ScrollX>
      <button
        type="button"
        onClick={copy}
        className="absolute right-3 top-3 rounded-full bg-bg px-3 py-1 text-[12px] font-semibold text-grey shadow-[inset_0_0_0_1px_var(--line)] transition-colors hover:text-ink"
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}
