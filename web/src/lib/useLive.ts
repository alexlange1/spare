"use client";

import { useEffect, useState } from "react";

import { carryForward, type LiveView, type NetworkSnapshot } from "./network.ts";

/** Poll /api/network while the tab is visible. Starts from the server-rendered snapshot, so nothing on
 *  the page loads late, and keeps the last good data through failed polls. */
export function useLiveNetwork(initial: NetworkSnapshot, intervalMs = 10_000): LiveView {
  const [view, setView] = useState<LiveView>(() => carryForward(null, initial));

  useEffect(() => {
    let timer: number | undefined;
    let controller: AbortController | undefined;

    async function poll() {
      controller?.abort();
      controller = new AbortController();
      try {
        const res = await fetch("/api/network", { signal: controller.signal, cache: "no-store" });
        if (res.ok) {
          const next = (await res.json()) as NetworkSnapshot;
          setView((prev) => carryForward(prev, next));
        }
      } catch {
        // Offline or aborted: keep what is on screen; the next poll tries again.
      }
    }

    function schedule() {
      window.clearInterval(timer);
      if (document.visibilityState === "visible") {
        timer = window.setInterval(poll, intervalMs);
      }
    }

    function onVisibility() {
      if (document.visibilityState === "visible") void poll();
      schedule();
    }

    // The server-rendered snapshot can come from a cache that is hours old after a quiet spell, so
    // refresh once right away instead of waiting a whole interval.
    if (document.visibilityState === "visible") void poll();
    schedule();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(timer);
      controller?.abort();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [intervalMs]);

  return view;
}

/** Current time, ticking once a second, for "updated 6 s ago" labels. Starts at ``initial`` so the server
 *  and the first client render agree. */
export function useNow(initial: number, tickMs = 1_000): number {
  const [now, setNow] = useState(initial);
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), tickMs);
    return () => window.clearInterval(id);
  }, [tickMs]);
  return now;
}
