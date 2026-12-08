import Link from "next/link";

import { Section } from "@/components/Section";
import { countryName, formatInt, formatUtcTime, modelName } from "@/lib/format";
import { rankCounts, type NetworkSnapshot } from "@/lib/network";

/** The live network on the landing page. Real gateway numbers only; a calm note before launch. */
export function NetworkLive({ snapshot }: { snapshot: NetworkSnapshot }) {
  const gateway = snapshot.gateway;
  if (gateway.state !== "ok") {
    return (
      <Section id="network" label="Live network">
        <div className="panel grid grid-cols-1 gap-8 p-8 md:grid-cols-[1fr_auto] md:items-end md:p-12">
          <div>
            <h2 className="h-section">
              The network is starting. <span className="text-silver">Live numbers appear here.</span>
            </h2>
            <p className="mt-6 max-w-[560px] text-grey">
              Testnet opens by 12 January. This page and the network dashboard show phones, countries and minutes
              straight from the gateway as soon as it answers.
            </p>
          </div>
          <Link href="/network" className="btn btn-ink">
            Network dashboard
          </Link>
        </div>
      </Section>
    );
  }
  const stats = gateway.data;
  const models = rankCounts(stats.models).slice(0, 5);
  const countries = rankCounts(stats.countries).slice(0, 5);
  return (
    <Section id="network" label="Live network">
      <div className="panel grid grid-cols-1 gap-10 p-8 md:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] md:p-12">
        <div>
          <p className="flex items-center gap-2 text-[15px] text-grey">
            <span className="live-dot" aria-hidden /> Live, as of {formatUtcTime(stats.generated_ms)}
          </p>
          <p className="num mt-6 text-[88px] md:text-[112px]">{formatInt(stats.phones_online)}</p>
          <p className="mt-3 text-grey">
            phones online in {Object.keys(stats.countries).length} countries, {formatInt(stats.minutes_24h)} minutes
            rented in the last 24 hours.
          </p>
          <Link href="/network" className="btn btn-ink mt-8">
            Open the live network
          </Link>
        </div>
        <div className="grid grid-cols-1 gap-8 sm:grid-cols-2">
          <TopList title="Models" rows={models.map((m) => ({ key: m.key, label: modelName(m.key), count: m.count }))} />
          <TopList title="Countries" rows={countries.map((c) => ({ key: c.key, label: countryName(c.key), count: c.count }))} />
        </div>
      </div>
    </Section>
  );
}

function TopList({ title, rows }: { title: string; rows: { key: string; label: string; count: number }[] }) {
  return (
    <div>
      <h3 className="text-[13px] font-semibold text-grey">{title}</h3>
      {rows.length === 0 ? (
        <p className="mt-3 text-[15px] text-grey">None online yet.</p>
      ) : (
        <ul className="hairline mt-3 border-t border-line">
          {rows.map((row) => (
            <li key={row.key} className="flex items-baseline justify-between gap-4 py-3 text-[15px]">
              <span className="truncate">{row.label}</span>
              <span className="num text-[17px]">{formatInt(row.count)}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
