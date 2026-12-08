"use client";

import {
  countryName,
  formatAgo,
  formatGatePercent,
  formatInt,
  formatPricePerMinute,
  formatTao,
  formatUtcTime,
  modelName,
  shortId,
} from "@/lib/format";
import {
  hiddenJobPassRate,
  isHealthy,
  isLive,
  rankCounts,
  sortedDays,
  verifiedPhones,
  type NetworkSnapshot,
  type ValidatorSummary,
} from "@/lib/network";
import type { NetworkStats } from "@/lib/protocol";
import { useLiveNetwork, useNow } from "@/lib/useLive";

import { CountList } from "./CountList";
import { MinersTable } from "./MinersTable";
import { MinutesChart } from "./MinutesChart";
import { PeriodStrip } from "./PeriodStrip";

/** The live network page. Every number comes from the gateway or a validator; nothing is filled in. */
export function Dashboard({ initial }: { initial: NetworkSnapshot }) {
  const view = useLiveNetwork(initial);
  const now = useNow(initial.fetched_ms);
  const { gateway, validator } = view.snapshot;

  return (
    <div className="mx-auto max-w-[1200px] px-4 pb-24 pt-10 sm:px-6 md:pt-14 lg:px-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h1 className="h-section">Network</h1>
        <StatusLine
          live={gateway.state === "ok"}
          stale={view.gatewayStale}
          asOf={gateway.state === "ok" ? gateway.data.generated_ms : null}
          now={now}
        />
      </div>

      {gateway.state === "ok" ? <Supply stats={gateway.data} /> : <Starting />}

      {validator.state === "ok" && <Verification status={validator.data} stale={view.validatorStale} />}

      {gateway.state === "ok" && <Ledger stats={gateway.data} validator={validator.state === "ok" ? validator.data : null} />}
    </div>
  );
}

function StatusLine({ live, stale, asOf, now }: { live: boolean; stale: boolean; asOf: number | null; now: number }) {
  if (!live || asOf === null) {
    return <p className="text-[15px] text-grey">Waiting for the gateway</p>;
  }
  if (stale) {
    return <p className="text-[15px] text-grey">Gateway not answering. Last snapshot as of {formatUtcTime(asOf)}</p>;
  }
  if (!isLive(asOf, now)) {
    return (
      <p className="text-[15px] text-grey">
        Last snapshot {formatAgo(asOf, now)} ({formatUtcTime(asOf)}), refreshing
      </p>
    );
  }
  return (
    <p className="flex items-center gap-2 text-[15px] text-grey">
      <span className="live-dot" aria-hidden /> Live, updated {formatAgo(asOf, Math.max(now, asOf))}
    </p>
  );
}

function Starting() {
  return (
    <section className="panel mt-10 p-8 md:p-12" aria-label="Network status">
      <h2 className="h-section max-w-[760px]">
        The network is starting. <span className="text-silver">Live numbers appear here.</span>
      </h2>
      <p className="mt-6 max-w-[620px] text-grey">
        Testnet opens by 12 January. As soon as the gateway answers, this page shows the phones online, where they
        are, the minutes rented and how validators score every miner. Until then it shows nothing rather than
        made-up numbers.
      </p>
    </section>
  );
}

function Supply({ stats }: { stats: NetworkStats }) {
  const models = rankCounts(stats.models);
  const countries = rankCounts(stats.countries);
  const figures = [
    { label: "in a session", value: formatInt(stats.phones_leased) },
    { label: "minutes, last 24 h", value: formatInt(stats.minutes_24h) },
    { label: "rentals, last 24 h", value: formatInt(stats.leases_24h) },
    { label: "miners online", value: formatInt(stats.miners_online) },
  ];
  return (
    <>
      <section aria-label="Phones online" className="mt-10 grid grid-cols-1 gap-10 border-b border-line pb-10 lg:grid-cols-[auto_1fr] lg:items-end lg:gap-16">
        <div>
          <p className="flex items-center gap-2 text-[15px] text-grey">
            <span className={stats.phones_online > 0 ? "live-dot" : "inline-block h-2 w-2 rounded-full bg-silver"} aria-hidden />
            Phones online
          </p>
          <p className="num mt-3 text-[96px] md:text-[128px]">{formatInt(stats.phones_online)}</p>
        </div>
        <dl className="grid grid-cols-2 gap-x-8 gap-y-6 sm:grid-cols-4">
          {figures.map((f) => (
            <div key={f.label} className="flex flex-col-reverse">
              <dt className="mt-2 text-[15px] text-grey">{f.label}</dt>
              <dd className="num text-[40px]">{f.value}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section aria-label="Usage" className="grid grid-cols-1 gap-10 border-b border-line py-10 lg:grid-cols-[2fr_1fr] lg:gap-16">
        <MinutesChart days={sortedDays(stats.minutes_by_day)} />
        <div className="flex flex-col justify-end">
          <p className="text-[13px] font-semibold text-grey">Price</p>
          <p className="num mt-3 text-[56px]">{formatPricePerMinute(stats.price_uusd_per_min)}</p>
          <p className="mt-2 text-[15px] text-grey">a minute, billed for the time the phone served</p>
        </div>
      </section>

      <section aria-label="Where the phones are" className="grid grid-cols-1 gap-10 border-b border-line py-10 md:grid-cols-2 md:gap-16">
        <CountList title="By model" rows={models} label={modelName} />
        <CountList title="By country" rows={countries} label={(code) => `${countryName(code)} · ${code}`} />
      </section>
    </>
  );
}

function Verification({ status, stale }: { status: ValidatorSummary; stale: boolean }) {
  const pass = hiddenJobPassRate(status.miners);
  return (
    <section aria-label="Verification" className="border-b border-line py-10">
      <div className="flex flex-wrap items-baseline justify-between gap-4">
        <h2 className="h-card">Verification</h2>
        <p className="text-[13px] text-grey">
          Validator <span className="font-mono">{shortId(status.validator_hotkey)}</span> · block {formatInt(status.block)}
          {stale && ` · last answer ${formatUtcTime(status.generated_ms)}`}
        </p>
      </div>
      <dl className="mt-8 grid grid-cols-2 gap-x-8 gap-y-6 md:grid-cols-4">
        <div className="flex flex-col-reverse">
          <dt className="mt-2 text-[15px] text-grey">verified phones</dt>
          <dd className="num text-[40px]">{formatInt(verifiedPhones(status.miners))}</dd>
        </div>
        <div className="flex flex-col-reverse">
          <dt className="mt-2 text-[15px] text-grey">
            hidden tests passed{pass.total > 0 && ` (${formatInt(pass.passed)} of ${formatInt(pass.total)})`}
          </dt>
          <dd className={`num text-[40px] ${pass.ratio === null ? "" : isHealthy(pass.ratio) ? "text-live" : "text-alert"}`}>
            {pass.ratio === null ? "–" : formatGatePercent(pass.ratio)}
          </dd>
        </div>
        <div className="flex flex-col-reverse">
          <dt className="mt-2 text-[15px] text-grey">bought back and burned in the scoring window</dt>
          <dd className="num text-[40px]">{formatTao(status.buybacks_rao)}</dd>
        </div>
        <div className="flex flex-col-reverse">
          <dt className="mt-2 text-[15px] text-grey">last weights block</dt>
          <dd className="num text-[40px]">{status.last_weights_block === null || status.last_weights_block === undefined ? "–" : formatInt(status.last_weights_block)}</dd>
        </div>
      </dl>
      {status.gateway_fraud && (
        <p className="mt-6 text-[15px] text-alert">This validator found a gateway ledger fault in its window, so usage pays nothing for it.</p>
      )}
      <div className="mt-10">
        <MinersTable miners={status.miners} />
      </div>
    </section>
  );
}

function Ledger({ stats, validator }: { stats: NetworkStats; validator: ValidatorSummary | null }) {
  const head = stats.ledger_head;
  return (
    <section aria-label="Ledger" className="py-10">
      <h2 className="h-card">Ledger</h2>
      <div className="mt-6 grid grid-cols-1 gap-10 md:grid-cols-2 md:gap-16">
        <div className="text-[15px]">
          {head ? (
            <>
              <p>
                Period <span className="num text-[17px]">{formatInt(head.period)}</span>, header{" "}
                <span className="font-mono text-[13px]" title={head.header_hash}>
                  {shortId(head.header_hash, 8, 6)}
                </span>
              </p>
              <p className="mt-2 text-grey">
                {head.committed && head.committed_block != null
                  ? `Committed on chain at block ${formatInt(head.committed_block)}`
                  : "Not committed on chain yet"}
              </p>
            </>
          ) : (
            <p className="text-grey">No ledger period closed yet.</p>
          )}
        </div>
        {validator && <PeriodStrip periods={validator.periods} />}
      </div>
    </section>
  );
}
