"use client";

import { useEffect, useRef, type ReactNode } from "react";

/** A horizontal scroller with no bar: it fades its right edge while more content is hidden there, and
 *  takes keyboard focus so it can be scrolled without a pointer. */
export function ScrollX({ children, label, className = "" }: { children: ReactNode; label: string; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      el.dataset.overflow = String(el.scrollWidth > el.clientWidth + 1);
      el.dataset.atEnd = String(el.scrollLeft + el.clientWidth >= el.scrollWidth - 1);
    };
    update();
    const observer = new ResizeObserver(update);
    observer.observe(el);
    el.addEventListener("scroll", update, { passive: true });
    return () => {
      observer.disconnect();
      el.removeEventListener("scroll", update);
    };
  }, []);

  return (
    // Scroll regions must be focusable when there is no visible bar (axe: scrollable-region-focusable).
    <div ref={ref} className={`scroll-x ${className}`} tabIndex={0} role="region" aria-label={label}>
      {children}
    </div>
  );
}
