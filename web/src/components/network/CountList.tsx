"use client";

import { useState } from "react";

import { formatInt } from "@/lib/format";
import type { RankedCount } from "@/lib/network";

const TOP = 8;

/** A hairline list of counts with a share bar; the top 8 first, the rest expand in place. */
export function CountList({
  title,
  rows,
  label,
}: {
  title: string;
  rows: RankedCount[];
  label: (key: string) => string;
}) {
  const [all, setAll] = useState(false);
  const shown = all ? rows : rows.slice(0, TOP);
  return (
    <div>
      <h2 className="text-[13px] font-semibold text-grey">{title}</h2>
      {rows.length === 0 ? (
        <p className="mt-3 border-t border-line pt-3 text-[15px] text-grey">None online.</p>
      ) : (
        <ul className="hairline mt-3 border-t border-line">
          {shown.map((row) => (
            <li key={row.key} className="grid grid-cols-[minmax(0,1fr)_72px_48px] items-center gap-4 py-3 text-[15px]">
              <span className="truncate" title={row.key}>
                {label(row.key)}
              </span>
              <span className="h-[4px] rounded-full bg-panel" aria-hidden>
                <span className="block h-full rounded-full bg-ink" style={{ width: `${Math.round(row.share * 100)}%` }} />
              </span>
              <span className="num text-right text-[17px]">{formatInt(row.count)}</span>
            </li>
          ))}
          {rows.length > TOP && (
            <li>
              <button type="button" onClick={() => setAll((v) => !v)} className="py-3 text-[15px] font-semibold">
                {all ? "Show fewer" : `Show all ${rows.length}`}
              </button>
            </li>
          )}
        </ul>
      )}
    </div>
  );
}
