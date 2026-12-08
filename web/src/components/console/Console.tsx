"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import { Wordmark } from "@/components/Wordmark";
import { consoleApi } from "@/lib/console/client";
import { costUusd, formatClock, formatUsd } from "@/lib/format";
import type { Balance, Lease } from "@/lib/protocol";
import { useNow } from "@/lib/useLive";

import { DeviceList } from "./DeviceList";
import { KeyForm } from "./KeyForm";
import { LeaseView } from "./LeaseView";

export type ConsoleSetup = {
  /** SPARE_GATEWAY_URL is set on this server. */
  gatewayConfigured: boolean;
  /** This server can hold sessions (SPARE_CONSOLE_SECRET in production). */
  sessionsConfigured: boolean;
  /** A valid sealed session cookie came with the page request. */
  signedIn: boolean;
  /** Server time when the page was rendered, for hydration-safe clocks. */
  renderedMs: number;
};

type Phase =
  | { kind: "signed-out" }
  | { kind: "browse" }
  | { kind: "lease"; lease: Lease }
  | { kind: "closed"; lease: Lease };

const PROVISIONING_POLL_MS = 1_000;
const ACTIVE_POLL_MS = 10_000;

/** The renter console: paste a key, pick a phone, use it live, release it. */
export function Console({ setup }: { setup: ConsoleSetup }) {
  const [phase, setPhase] = useState<Phase>(setup.signedIn ? { kind: "browse" } : { kind: "signed-out" });
  const [balance, setBalance] = useState<Balance | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const now = useNow(setup.renderedMs);

  // The balance changes when a lease starts or ends, so read it again whenever the list or a summary shows.
  const showsBalance = phase.kind === "browse" || phase.kind === "closed";
  useEffect(() => {
    if (!showsBalance) return;
    let current = true;
    void consoleApi.balance().then((result) => {
      if (!current) return;
      if (result.ok) setBalance(result.data);
      else if (result.status === 401) setPhase({ kind: "signed-out" });
    });
    return () => {
      current = false;
    };
  }, [showsBalance, phase]);

  const leaseId = phase.kind === "lease" ? phase.lease.lease_id : null;
  const leaseStatus = phase.kind === "lease" ? phase.lease.status : null;

  const syncLease = useCallback(async (id: string) => {
    const result = await consoleApi.lease(id);
    if (!result.ok) {
      if (result.status === 401) setPhase({ kind: "signed-out" });
      return;
    }
    const { lease, closed } = result.data;
    if (closed || lease.status === "ended" || lease.status === "failed") setPhase({ kind: "closed", lease });
    else setPhase({ kind: "lease", lease });
  }, []);

  // Follow the lease: quickly while the phone is set up, then slowly to notice an end we did not cause.
  useEffect(() => {
    if (!leaseId) return;
    const every = leaseStatus === "provisioning" ? PROVISIONING_POLL_MS : ACTIVE_POLL_MS;
    const id = window.setInterval(() => void syncLease(leaseId), every);
    return () => window.clearInterval(id);
  }, [leaseId, leaseStatus, syncLease]);

  async function release() {
    if (phase.kind !== "lease") return;
    const result = await consoleApi.release(phase.lease.lease_id);
    if (result.ok) setPhase({ kind: "closed", lease: result.data.lease });
    else setNotice(result.message);
  }

  async function signOut() {
    await consoleApi.signOut();
    setBalance(null);
    setPhase({ kind: "signed-out" });
  }

  if (!setup.gatewayConfigured || !setup.sessionsConfigured) {
    return (
      <Shell right={null}>
        <Unavailable gateway={setup.gatewayConfigured} />
      </Shell>
    );
  }

  const header =
    phase.kind === "lease" ? (
      <SessionHeader lease={phase.lease} now={now} onRelease={() => void release()} />
    ) : phase.kind === "signed-out" ? null : (
      <div className="flex items-center gap-5 text-[15px]">
        {balance && (
          <span className="text-grey">
            Balance <span className="num text-[17px] text-ink">{formatUsd(balance.available_uusd)}</span>
          </span>
        )}
        <button type="button" className="btn btn-soft btn-sm" onClick={() => void signOut()}>
          Sign out
        </button>
      </div>
    );

  return (
    <Shell right={header}>
      {notice && (
        <p role="alert" className="px-4 pt-3 text-center text-[15px] text-alert md:px-8">
          {notice}{" "}
          <button type="button" className="link text-ink" onClick={() => setNotice(null)}>
            Dismiss
          </button>
        </p>
      )}
      {phase.kind === "signed-out" && (
        <KeyForm
          onSignedIn={(b) => {
            setBalance(b);
            setPhase({ kind: "browse" });
          }}
        />
      )}
      {phase.kind === "browse" && <DeviceList onRented={(lease) => setPhase({ kind: "lease", lease })} />}
      {phase.kind === "lease" && (
        <LeaseView
          key={phase.lease.lease_id}
          lease={phase.lease}
          now={now}
          onEnded={() => void syncLease(phase.lease.lease_id)}
          onExtended={(lease) => setPhase({ kind: "lease", lease })}
        />
      )}
      {phase.kind === "closed" && <Closed lease={phase.lease} onAgain={() => setPhase({ kind: "browse" })} />}
    </Shell>
  );
}

function Shell({ right, children }: { right: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="flex h-svh flex-col overflow-hidden">
      <header className="flex h-[60px] shrink-0 items-center justify-between gap-4 border-b border-line px-4 md:px-8">
        <div className="flex items-baseline gap-3">
          <Wordmark />
          <span className="text-[15px] text-grey">Console</span>
        </div>
        {right}
      </header>
      <main className="min-h-0 flex-1 overflow-y-auto overscroll-contain">{children}</main>
    </div>
  );
}

function SessionHeader({ lease, now, onRelease }: { lease: Lease; now: number; onRelease: () => void }) {
  const elapsed = lease.started_ms ? now - lease.started_ms : 0;
  return (
    <div className="flex items-center gap-5 text-[15px]">
      <span className="num hidden text-[20px] sm:inline" aria-label="Session time">
        {formatClock(elapsed)}
      </span>
      <span className="num hidden text-[20px] text-grey sm:inline" aria-label="Cost so far">
        {formatUsd(costUusd(elapsed, lease.price_uusd_per_min))}
      </span>
      <button type="button" className="btn btn-ink btn-sm" onClick={onRelease}>
        Release
      </button>
    </div>
  );
}

function Closed({ lease, onAgain }: { lease: Lease; onAgain: () => void }) {
  const minutes = lease.billed_ms != null ? formatClock(lease.billed_ms) : "–";
  return (
    <div className="mx-auto flex h-full max-w-[440px] flex-col justify-center px-4">
      <h1 className="h-section">
        Phone released. <span className="text-silver">Its user is deleted.</span>
      </h1>
      <dl className="hairline mt-8 border-y border-line text-[15px]">
        <div className="flex items-baseline justify-between py-3">
          <dt className="text-grey">Phone</dt>
          <dd>{lease.model}</dd>
        </div>
        <div className="flex items-baseline justify-between py-3">
          <dt className="text-grey">Billed time</dt>
          <dd className="num text-[17px]">{minutes}</dd>
        </div>
        <div className="flex items-baseline justify-between py-3">
          <dt className="text-grey">Cost</dt>
          <dd className="num text-[17px]">{lease.cost_uusd != null ? formatUsd(lease.cost_uusd) : "–"}</dd>
        </div>
        {lease.end_reason && (
          <div className="flex items-baseline justify-between py-3">
            <dt className="text-grey">Ended</dt>
            <dd>{lease.end_reason.replace(/_/g, " ")}</dd>
          </div>
        )}
      </dl>
      <button type="button" className="btn btn-ink mt-8 self-start" onClick={onAgain}>
        Rent another phone
      </button>
    </div>
  );
}

function Unavailable({ gateway }: { gateway: boolean }) {
  return (
    <div className="mx-auto flex h-full max-w-[520px] flex-col justify-center px-4">
      <h1 className="h-section">
        The console opens with the network. <span className="text-silver">Testnet opens by 12 January.</span>
      </h1>
      <p className="mt-6 text-grey">
        {gateway
          ? "Sessions are not set up on this server yet."
          : "This site is not connected to a Spare gateway yet."}{" "}
        Until then, the docs show how renting works.
      </p>
      <div className="mt-8 flex flex-wrap gap-4">
        <Link href="/docs/renter-api" className="btn btn-ink">
          Read the renter docs
        </Link>
        <Link href="/" className="btn btn-soft">
          Back to Spare
        </Link>
      </div>
    </div>
  );
}
