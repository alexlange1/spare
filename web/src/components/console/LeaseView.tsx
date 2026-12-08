"use client";

import { useRef, useState, type FormEvent } from "react";

import { PhoneFrame } from "@/components/PhoneFrame";
import { consoleApi } from "@/lib/console/client";
import { costUusd, countryName, formatClock, formatUsd } from "@/lib/format";
import type { Lease } from "@/lib/protocol";

import { LiveScreen } from "./LiveScreen";
import { screenWidth } from "./screen-width";

type LogEntry = { id: number; text: string; ok: boolean };

/** One running lease: the phone's screen in the middle, the session on the left, controls on the right. */
export function LeaseView({
  lease,
  now,
  onEnded,
  onExtended,
}: {
  lease: Lease;
  now: number;
  onEnded: () => void;
  onExtended: (lease: Lease) => void;
}) {
  const active = lease.status === "active";
  const [log, setLog] = useState<LogEntry[]>([]);
  const [text, setText] = useState("");
  const nextId = useRef(0);

  const elapsed = lease.started_ms ? now - lease.started_ms : 0;
  const left = lease.expires_ms ? lease.expires_ms - now : null;
  const aspect = lease.screen.width / lease.screen.height;

  function note(entry: Omit<LogEntry, "id">) {
    nextId.current += 1;
    const id = nextId.current;
    setLog((prev) => [{ ...entry, id }, ...prev].slice(0, 30));
  }

  /** Send one device action and log its outcome. */
  async function act(action: Record<string, unknown>, label: string): Promise<void> {
    const result = await consoleApi.act(lease.lease_id, action);
    if (result.ok) {
      const outcome = result.data.ok
        ? `${result.data.latency_ms} ms`
        : (result.data.error ?? result.data.error_code ?? "failed");
      note({ text: `${label} · ${outcome}`, ok: result.data.ok });
    } else {
      note({ text: `${label} · ${result.message}`, ok: false });
    }
  }

  async function typeText(event: FormEvent) {
    event.preventDefault();
    const value = text;
    if (!value) return;
    setText("");
    await act({ action: "type_text", text: value, submit: false }, `Type “${value.length > 24 ? `${value.slice(0, 24)}…` : value}”`);
  }

  async function extend() {
    const result = await consoleApi.extend(lease.lease_id, 10);
    if (result.ok) {
      onExtended(result.data);
      note({ text: "Added 10 minutes", ok: true });
    } else {
      note({ text: `Extend · ${result.message}`, ok: false });
    }
  }

  // One column on small screens stacks phone, session and controls at their natural heights and lets the page
  // scroll; only the three-column layout is held to the viewport (a fixed height would squeeze the stacked
  // rows and let the phone frame spill over the session details).
  return (
    <div className="grid min-h-0 grid-cols-1 gap-6 px-4 py-5 md:h-full md:grid-cols-[220px_minmax(0,1fr)_220px] md:gap-8 md:px-8">
      <aside aria-label="Session" className="order-2 flex min-h-0 flex-col text-[15px] md:order-1">
        <dl className="hairline border-y border-line">
          <Row label="Phone" value={lease.model} />
          <Row label="Country" value={countryName(lease.country)} />
          <Row label="Status" value={active ? "Active" : "Setting up the phone"} />
          <Row label="Time" value={formatClock(elapsed)} mono />
          <Row label="Left" value={left === null ? "–" : formatClock(left)} mono />
          <Row label="Cost so far" value={`about ${formatUsd(costUusd(elapsed, lease.price_uusd_per_min))}`} />
          <Row label="Reserved" value={formatUsd(lease.reserved_uusd)} />
        </dl>
        <button type="button" className="btn btn-soft btn-sm mt-4 self-start" onClick={() => void extend()} disabled={!active}>
          Add 10 minutes
        </button>
        <details className="mt-auto pt-6">
          <summary className="cursor-pointer text-[13px] font-semibold text-grey">Session log</summary>
          <ol
            className="mt-2 max-h-[180px] overflow-y-auto overscroll-contain text-[13px]"
            tabIndex={0}
            aria-label="Session log"
          >
            {log.length === 0 && <li className="text-grey">Nothing yet.</li>}
            {log.map((entry) => (
              <li key={entry.id} className={`py-1 ${entry.ok ? "text-grey" : "text-alert"}`}>
                {entry.text}
              </li>
            ))}
          </ol>
        </details>
      </aside>

      <div className="order-1 flex min-h-0 flex-col items-center md:order-2">
        {active ? (
          <LiveScreen lease={lease} aspect={aspect} onAct={act} onEnded={onEnded} />
        ) : (
          <PhoneFrame aspect={aspect} style={{ width: screenWidth(aspect) }}>
            <div className="absolute inset-0 flex items-center justify-center p-6 text-center text-[15px] text-grey">
              Setting up the phone. This is not billed.
            </div>
          </PhoneFrame>
        )}
      </div>

      <div className="order-3 flex flex-col gap-6">
        <div>
          <p className="text-[13px] font-semibold text-grey">Buttons</p>
          <div className="mt-3 flex flex-wrap gap-2">
            {(["BACK", "HOME", "RECENTS", "ENTER"] as const).map((button) => (
              <button
                key={button}
                type="button"
                className="btn btn-soft btn-sm"
                disabled={!active}
                onClick={() => void act({ action: "press_button", button }, button.charAt(0) + button.slice(1).toLowerCase())}
              >
                {button.charAt(0) + button.slice(1).toLowerCase()}
              </button>
            ))}
          </div>
        </div>
        <form onSubmit={typeText}>
          <label htmlFor="type-text" className="text-[13px] font-semibold text-grey">
            Type on the phone
          </label>
          <input
            id="type-text"
            className="input mt-3"
            value={text}
            maxLength={2000}
            onChange={(e) => setText(e.target.value)}
            disabled={!active}
            autoComplete="off"
          />
        </form>
        <p className="text-[13px] text-grey">Click the screen to tap, drag to swipe.</p>
      </div>
    </div>
  );
}

function Row({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-4 py-2.5">
      <dt className="text-grey">{label}</dt>
      <dd className={mono ? "num text-[17px]" : "text-right font-medium"}>{value}</dd>
    </div>
  );
}
