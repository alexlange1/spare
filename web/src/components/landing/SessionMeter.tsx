"use client";

import { useEffect, useState } from "react";

import { costUusd, formatClock, formatUsd } from "@/lib/format";

const PRICE_UUSD_PER_MIN = 30_000;

/** The hero phone's screen: an example session whose clock and cost run at the real price, using the
 *  gateway's billing rule. It is labelled as an example, never as a live rental. */
export function SessionMeter() {
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    const start = performance.now();
    const id = window.setInterval(() => setElapsed(performance.now() - start), 250);
    return () => window.clearInterval(id);
  }, []);

  return (
    <div className="absolute inset-0 flex flex-col px-[9cqw] pb-[10cqw] pt-[12cqw]">
      <p className="text-[4.6cqw] font-medium text-grey">Example session</p>
      <p className="mt-[1.5cqw] text-[6.2cqw] font-semibold leading-tight">Pixel 8a</p>
      <div className="mt-auto">
        <p className="num text-[23cqw]" aria-label="Elapsed time">
          {formatClock(elapsed)}
        </p>
        <div className="mt-[6cqw] flex items-baseline justify-between border-t border-line pt-[4cqw] text-[5.2cqw]">
          <span className="text-grey">Cost so far</span>
          <span className="num text-[7cqw]">{formatUsd(costUusd(elapsed, PRICE_UUSD_PER_MIN))}</span>
        </div>
        <div className="mt-[3cqw] flex items-baseline justify-between text-[5.2cqw]">
          <span className="text-grey">Price</span>
          <span className="num text-[7cqw]">3¢ a minute</span>
        </div>
      </div>
      <div className="mt-[9cqw] flex h-[13cqw] items-center justify-center rounded-full bg-ink text-[5cqw] font-semibold text-bg">
        Release
      </div>
    </div>
  );
}
