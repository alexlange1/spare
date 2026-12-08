"use client";

import { useState } from "react";

import { formatInt } from "@/lib/format";

/** Minutes rented per UTC day: grey bars, the newest day in ink, the hovered value written above its bar. */
export function MinutesChart({ days }: { days: { day: string; minutes: number }[] }) {
  const [active, setActive] = useState<number | null>(null);

  if (days.length === 0) {
    return <p className="flex h-[180px] items-center text-[15px] text-grey">No rentals recorded yet.</p>;
  }
  const max = Math.max(...days.map((d) => d.minutes), 1);
  const shown = active ?? days.length - 1;

  return (
    <figure>
      <figcaption className="flex items-baseline justify-between gap-4">
        <span className="text-[13px] font-semibold text-grey">Minutes rented per day (UTC)</span>
        <span className="text-[13px] text-grey">
          {days[shown]?.day}: <span className="num text-[15px] text-ink">{formatInt(days[shown]?.minutes ?? 0)}</span>
        </span>
      </figcaption>
      <div
        className="mt-5 flex h-[180px] items-end gap-[3px]"
        role="img"
        aria-label={`Minutes rented per day, ${days.length} days, newest ${formatInt(days[days.length - 1].minutes)}`}
        onMouseLeave={() => setActive(null)}
      >
        {days.map((d, i) => (
          <div
            key={d.day}
            className="flex h-full min-w-0 flex-1 items-end"
            onMouseEnter={() => setActive(i)}
          >
            <div
              className={`w-full rounded-t-[3px] transition-colors ${
                i === shown ? "bg-ink" : "bg-silver/60"
              }`}
              style={{ height: `${Math.max(d.minutes > 0 ? 2 : 0, (d.minutes / max) * 100)}%` }}
            />
          </div>
        ))}
      </div>
      <div className="mt-2 flex justify-between text-[12px] text-grey">
        <span>{days[0].day}</span>
        <span>{days[days.length - 1].day}</span>
      </div>
    </figure>
  );
}
