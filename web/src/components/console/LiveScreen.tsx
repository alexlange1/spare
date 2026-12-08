"use client";

import { useRef, useState, type PointerEvent } from "react";

import { PhoneFrame } from "@/components/PhoneFrame";
import { classifyGesture, toScreenPoint } from "@/lib/console/coords";
import type { Lease } from "@/lib/protocol";

import { screenWidth } from "./screen-width";
import { useLeaseScreen, type ScreenMode } from "./useLeaseScreen";

const MODE_TEXT: Record<ScreenMode, string> = {
  connecting: "Connecting to the screen",
  live: "Live",
  snapshots: "Live stream unavailable, refreshing screenshots",
  unavailable: "The screen is not reachable right now",
};

/** The rented phone's screen. A click taps that point, a drag swipes; both in real screen pixels. */
export function LiveScreen({
  lease,
  aspect,
  onAct,
  onEnded,
}: {
  lease: Lease;
  aspect: number;
  onAct: (action: Record<string, unknown>, label: string) => Promise<void>;
  onEnded: () => void;
}) {
  const { frame, mode, refresh } = useLeaseScreen(lease.lease_id, onEnded);
  const [pending, setPending] = useState(false);
  const start = useRef<{ x: number; y: number; t: number } | null>(null);

  async function send(action: Record<string, unknown>, label: string) {
    setPending(true);
    await onAct(action, label);
    setPending(false);
    if (mode !== "live") void refresh();
  }

  function onPointerDown(e: PointerEvent<HTMLImageElement>) {
    const p = toScreenPoint(e.clientX, e.clientY, e.currentTarget.getBoundingClientRect(), lease.screen);
    if (!p) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    start.current = { ...p, t: performance.now() };
  }

  function onPointerUp(e: PointerEvent<HTMLImageElement>) {
    const from = start.current;
    start.current = null;
    if (!from) return;
    const rect = e.currentTarget.getBoundingClientRect();
    // A drag that leaves the image ends on the screen's edge.
    const x = Math.min(rect.right - 1, Math.max(rect.left, e.clientX));
    const y = Math.min(rect.bottom - 1, Math.max(rect.top, e.clientY));
    const to = toScreenPoint(x, y, rect, lease.screen);
    if (!to) return;
    if (classifyGesture(from, to, lease.screen) === "tap") {
      void send({ action: "tap", x: from.x, y: from.y }, `Tap ${from.x}, ${from.y}`);
      return;
    }
    const duration = Math.round(Math.min(5_000, Math.max(50, performance.now() - from.t)));
    void send(
      { action: "swipe", x1: from.x, y1: from.y, x2: to.x, y2: to.y, duration_ms: duration },
      `Swipe ${from.x}, ${from.y} → ${to.x}, ${to.y}`,
    );
  }

  return (
    <>
      <PhoneFrame aspect={aspect} style={{ width: screenWidth(aspect) }}>
        {frame ? (
          // eslint-disable-next-line @next/next/no-img-element -- object URLs of live frames, not static assets
          <img
            src={frame}
            alt={`Screen of the rented ${lease.model}`}
            draggable={false}
            onPointerDown={onPointerDown}
            onPointerUp={onPointerUp}
            onPointerCancel={() => (start.current = null)}
            className="absolute inset-0 h-full w-full cursor-pointer select-none object-fill"
            style={{ touchAction: "none" }}
          />
        ) : (
          <div className="absolute inset-0 flex items-center justify-center p-6 text-center text-[15px] text-grey">
            {MODE_TEXT[mode]}
          </div>
        )}
      </PhoneFrame>
      <p className="mt-3 flex h-5 items-center gap-2 text-[13px] text-grey" aria-live="polite">
        {mode === "live" && <span className="live-dot" aria-hidden />}
        {frame ? MODE_TEXT[mode] : ""}
        {pending && " · sending"}
      </p>
    </>
  );
}
