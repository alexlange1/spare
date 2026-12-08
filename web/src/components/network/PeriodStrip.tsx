import { formatInt } from "@/lib/format";
import { recentPeriods, verdictTone } from "@/lib/network";

const LABELS: Record<string, string> = {
  good: "committed on time",
  missing_commit: "no commitment",
  late_commit: "committed late",
  hash_mismatch: "hash mismatch",
  forked: "two hashes for one period",
  unchained: "not chained",
  bad_sig: "bad signature",
  bad_header: "bad header",
  bad_leaf: "bad leaf",
  file_unavailable: "file unavailable",
  unknown: "chain blocks not readable yet, nobody blamed",
};

const FILL = { good: "fill-live", neutral: "fill-grey", bad: "fill-alert" } as const;

const CELL = 13;

/** The newest ledger periods as one row of cells: green when the validator found the period GOOD, grey when it
 *  could not judge it yet (`unknown`), red otherwise. */
export function PeriodStrip({ periods, limit = 48 }: { periods: Record<string, string>; limit?: number }) {
  const rows = recentPeriods(periods, limit);
  if (rows.length === 0) return <p className="text-[15px] text-grey">No periods checked yet.</p>;
  const good = rows.filter((r) => verdictTone(r.verdict) === "good").length;
  const bad = rows.filter((r) => verdictTone(r.verdict) === "bad").length;
  const open = rows.length - good - bad;
  return (
    <div>
      <svg
        role="img"
        aria-label={`${rows.length} ledger periods, ${bad} not good`}
        viewBox={`0 0 ${rows.length * CELL} 20`}
        width={rows.length * CELL}
        height={20}
        className="max-w-full"
      >
        {rows.map((r, i) => (
          <rect
            key={r.period}
            x={i * CELL}
            width={CELL - 3}
            height={20}
            rx={2}
            className={FILL[verdictTone(r.verdict)]}
          >
            <title>{`Period ${r.period}: ${LABELS[r.verdict] ?? r.verdict}`}</title>
          </rect>
        ))}
      </svg>
      <p className="mt-3 text-[13px] text-grey">
        Periods {formatInt(rows[0].period)} to {formatInt(rows[rows.length - 1].period)}: {good} good
        {open > 0 && <>, {open} not judged yet</>}
        {bad > 0 && <span className="text-alert">, {bad} not good</span>}
      </p>
    </div>
  );
}
