import type { NetworkSnapshot } from "@/lib/network";
import { formatInt } from "@/lib/format";

/** One line about the live network: real numbers from the gateway, or a calm "starting" note. */
export function LiveLine({ snapshot, className = "" }: { snapshot: NetworkSnapshot; className?: string }) {
  const gateway = snapshot.gateway;
  if (gateway.state !== "ok") {
    return (
      <p className={`flex items-center gap-2 text-[15px] text-grey ${className}`}>
        <span className="inline-block h-2 w-2 rounded-full bg-silver" aria-hidden />
        Network starting. Testnet opens by 12 January.
      </p>
    );
  }
  const stats = gateway.data;
  const countries = Object.keys(stats.countries).length;
  return (
    <p className={`flex items-center gap-2 text-[15px] ${className}`}>
      <span className="live-dot" aria-hidden />
      <span className="num text-[17px]">{formatInt(stats.phones_online)}</span>
      <span className="text-grey">
        {stats.phones_online === 1 ? "phone" : "phones"} online
        {countries > 0 && ` in ${countries} ${countries === 1 ? "country" : "countries"}`}
      </span>
    </p>
  );
}
