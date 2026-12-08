"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";

import { consoleApi } from "@/lib/console/client";
import type { Balance } from "@/lib/protocol";

/** Paste an API key. The server checks it with the gateway and keeps it in a sealed httpOnly cookie. */
export function KeyForm({ onSignedIn }: { onSignedIn: (balance: Balance) => void }) {
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    const result = await consoleApi.signIn(key.trim());
    setBusy(false);
    if (result.ok) {
      setKey("");
      onSignedIn(result.data);
    } else {
      setError(result.message);
    }
  }

  return (
    <div className="mx-auto flex h-full w-full max-w-[440px] flex-col justify-center px-4">
      <h1 className="h-section">Rent a real phone.</h1>
      <p className="mt-4 text-grey">Paste your Spare API key to see the phones you can rent.</p>
      <form onSubmit={submit} className="mt-8 flex flex-col gap-3">
        <label htmlFor="api-key" className="sr-only">
          API key
        </label>
        <input
          id="api-key"
          className="input font-mono text-[14px]"
          type="password"
          autoComplete="off"
          spellCheck={false}
          placeholder="spk_…"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          required
        />
        <button type="submit" className="btn btn-ink" disabled={busy || key.trim().length === 0}>
          {busy ? "Checking" : "Continue"}
        </button>
        {error && (
          <p role="alert" className="text-[15px] text-alert">
            {error}
          </p>
        )}
      </form>
      <p className="mt-8 text-[15px] text-grey">
        The key stays on this site&apos;s server in a sealed cookie and is never readable by this page.{" "}
        <Link href="/docs/renter-api" className="link">
          How to get a key
        </Link>
      </p>
    </div>
  );
}
