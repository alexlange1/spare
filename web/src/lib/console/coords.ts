// Clicks on the live screen become device actions in screen pixels (ScreenshotMeta: coordinates for tap
// and swipe are always in the phone's real screen pixels).

export type Rect = { left: number; top: number; width: number; height: number };
export type ScreenSize = { width: number; height: number };

/** Map a pointer position over the displayed frame to a screen pixel, clamped to the screen. Returns null
 *  for a frame with no size or a point outside it. */
export function toScreenPoint(clientX: number, clientY: number, rect: Rect, screen: ScreenSize): { x: number; y: number } | null {
  if (rect.width <= 0 || rect.height <= 0) return null;
  const fx = (clientX - rect.left) / rect.width;
  const fy = (clientY - rect.top) / rect.height;
  if (fx < 0 || fx > 1 || fy < 0 || fy > 1) return null;
  const x = Math.min(screen.width - 1, Math.max(0, Math.round(fx * screen.width)));
  const y = Math.min(screen.height - 1, Math.max(0, Math.round(fy * screen.height)));
  return { x, y };
}

/** Swipe when the pointer moved far enough (in screen pixels), otherwise a tap. */
export function classifyGesture(
  start: { x: number; y: number },
  end: { x: number; y: number },
  screen: ScreenSize,
): "tap" | "swipe" {
  const threshold = Math.max(24, Math.round(Math.min(screen.width, screen.height) * 0.04));
  return Math.hypot(end.x - start.x, end.y - start.y) >= threshold ? "swipe" : "tap";
}
