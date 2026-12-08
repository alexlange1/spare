import type { CSSProperties, ReactNode } from "react";

/** A phone bezel whose corner radii scale with its width (container query units), so it keeps its
 *  proportions at any size. ``aspect`` is the screen's width / height. */
export function PhoneFrame({
  children,
  aspect = 1080 / 2400,
  className = "",
  style,
}: {
  children: ReactNode;
  aspect?: number;
  className?: string;
  style?: CSSProperties;
}) {
  return (
    <div className={className} style={{ containerType: "inline-size", ...style }}>
      <div
        className="relative bg-black"
        style={{
          padding: "2.6cqw",
          borderRadius: "13cqw",
          boxShadow: "0 30px 80px -24px rgb(0 0 0 / 0.35), 0 0 0 1px rgb(255 255 255 / 0.08)",
        }}
      >
        <div className="relative overflow-hidden bg-raised" style={{ borderRadius: "10.6cqw", aspectRatio: aspect }}>
          {children}
        </div>
      </div>
    </div>
  );
}
