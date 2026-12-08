"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { consoleApi } from "@/lib/console/client";

export type ScreenMode = "connecting" | "live" | "snapshots" | "unavailable";

const SNAPSHOT_EVERY_MS = 1_500;
const STREAM_RETRY_MS = 15_000;

/** The live screen of one lease: JPEG frames over the gateway's stream WebSocket, opened with a view ticket
 *  that this site's server mints. When the stream cannot be opened it falls back to screenshots, so the
 *  console keeps working (more slowly) without it. ``onEnded`` fires on the stream's "ended" event. */
export function useLeaseScreen(leaseId: string, onEnded: () => void) {
  const [frame, setFrame] = useState<string | null>(null);
  const [mode, setMode] = useState<ScreenMode>("connecting");
  const urlRef = useRef<string | null>(null);
  const modeRef = useRef<ScreenMode>("connecting");
  const endedRef = useRef(onEnded);

  useEffect(() => {
    endedRef.current = onEnded;
  }, [onEnded]);

  const show = useCallback((url: string) => {
    const previous = urlRef.current;
    urlRef.current = url;
    setFrame(url);
    if (previous) URL.revokeObjectURL(previous);
  }, []);

  const switchMode = useCallback((next: ScreenMode) => {
    modeRef.current = next;
    setMode(next);
  }, []);

  /** Fetch one screenshot now (after an action, or on the snapshot timer). */
  const refresh = useCallback(async () => {
    const url = await consoleApi.screenshot(leaseId);
    if (url) show(url);
    return url !== null;
  }, [leaseId, show]);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let snapshotTimer: number | undefined;
    let retryTimer: number | undefined;
    let closed = false;

    /** Show screenshots until the stream works, and try the stream again every STREAM_RETRY_MS. */
    function startSnapshots() {
      if (closed) return;
      if (snapshotTimer === undefined) {
        switchMode("snapshots");
        const tick = async () => {
          const ok = await refresh();
          if (closed || modeRef.current === "live") return;
          if (!ok && frameMissing()) switchMode("unavailable");
          else if (ok && modeRef.current === "unavailable") switchMode("snapshots");
        };
        void tick();
        snapshotTimer = window.setInterval(tick, SNAPSHOT_EVERY_MS);
      }
      window.clearTimeout(retryTimer);
      retryTimer = window.setTimeout(openStream, STREAM_RETRY_MS);
    }

    function stopSnapshots() {
      window.clearInterval(snapshotTimer);
      window.clearTimeout(retryTimer);
      snapshotTimer = undefined;
    }

    function frameMissing() {
      return urlRef.current === null;
    }

    async function openStream() {
      if (closed || socket) return;
      const ticket = await consoleApi.viewTicket(leaseId);
      if (closed) return;
      if (!ticket.ok) {
        startSnapshots();
        return;
      }
      let ws: WebSocket;
      try {
        ws = new WebSocket(ticket.data.stream_url);
      } catch {
        startSnapshots();
        return;
      }
      socket = ws;
      ws.binaryType = "blob";
      ws.onopen = () => ws.send(JSON.stringify({ ticket: ticket.data.ticket }));
      ws.onmessage = (event: MessageEvent<Blob | string>) => {
        if (typeof event.data === "string") {
          try {
            const message = JSON.parse(event.data) as { event?: string };
            if (message.event === "ended") endedRef.current();
          } catch {
            // Not an event we know; ignore it.
          }
          return;
        }
        if (modeRef.current !== "live") {
          stopSnapshots();
          switchMode("live");
        }
        show(URL.createObjectURL(event.data));
      };
      ws.onclose = () => {
        if (socket === ws) socket = null;
        if (!closed) startSnapshots();
      };
    }

    void openStream();
    return () => {
      closed = true;
      stopSnapshots();
      socket?.close();
      if (urlRef.current) URL.revokeObjectURL(urlRef.current);
      urlRef.current = null;
    };
  }, [leaseId, refresh, show, switchMode]);

  return { frame, mode, refresh };
}
