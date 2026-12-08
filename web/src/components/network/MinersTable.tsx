import { ScrollX } from "@/components/ScrollX";
import { formatGatePercent, formatInt, formatPercent, shortId } from "@/lib/format";
import { isHealthy, rankMiners, type MinerRow } from "@/lib/network";

/** Miners as one validator scores them. Reliability below the 90 % gate is the only red text. */
export function MinersTable({ miners }: { miners: MinerRow[] }) {
  if (miners.length === 0) {
    return <p className="border-t border-line pt-4 text-[15px] text-grey">No miners scored yet.</p>;
  }
  const rows = rankMiners(miners);
  return (
    <ScrollX label="Miners">
      <table className="w-full min-w-[720px] border-collapse text-left text-[15px]">
        <thead>
          <tr className="text-[13px] text-grey">
            {["UID", "Hotkey", "Verified phones", "Reliability", "Uptime", "Hidden tests", "Weight"].map((h) => (
              <th key={h} scope="col" className="pb-3 pr-6 font-semibold last:pr-0 last:text-right">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((m) => (
            <tr key={m.uid} className="border-t border-line">
              <td className="num py-3 pr-6 text-[17px]">{m.uid}</td>
              <td className="py-3 pr-6 font-mono text-[13px]" title={m.hotkey}>
                {shortId(m.hotkey)}
              </td>
              <td className="num py-3 pr-6 text-[17px]">
                {formatInt(m.verified_devices)}
                {m.duplicate_devices + m.rejected_devices > 0 && (
                  <span className="ml-2 font-sans text-[13px] text-grey">
                    {formatInt(m.duplicate_devices + m.rejected_devices)} not counted
                  </span>
                )}
              </td>
              <td className={`num py-3 pr-6 text-[17px] ${isHealthy(m.reliability) ? "" : "text-alert"}`}>
                {formatGatePercent(m.reliability)}
              </td>
              <td className="num py-3 pr-6 text-[17px]">{formatPercent(m.uptime)}</td>
              <td className="num py-3 pr-6 text-[17px]">
                {formatInt(m.tests_passed)}/{formatInt(m.tests_total)}
              </td>
              <td className="num py-3 text-right text-[17px]">{formatPercent(m.weight)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollX>
  );
}
