import Link from "next/link";

/** The Spare logo: a rack of four phones, the spare one raised and in the live colour, beside the lowercase wordmark. */
export function Wordmark({ className = "" }: { className?: string }) {
  return (
    <Link
      href="/"
      aria-label="Spare home"
      className={`display flex items-center gap-2.5 text-[24px] font-medium leading-none ${className}`}
    >
      <RackMark className="h-[22px] w-auto" />
      spare
    </Link>
  );
}

const PHONE_W = 13;
const PHONE_GAP = 3;

/** Phones stand on one baseline; the third is the spare one. Black phones follow the text colour. */
export function RackMark({ className = "" }: { className?: string }) {
  return (
    <svg viewBox="0 0 61 44" aria-hidden className={className}>
      {[0, 1, 2, 3].map((i) => {
        const spare = i === 2;
        const height = spare ? 42 : 32;
        const x = i * (PHONE_W + PHONE_GAP);
        const y = 44 - height;
        return (
          <g key={i}>
            <rect x={x} y={y} width={PHONE_W} height={height} rx={3.6} fill={spare ? "var(--live)" : "currentColor"} />
            <rect x={x + 4} y={y + 3.4} width={5} height={1.5} rx={0.75} fill="var(--bg, #fff)" />
          </g>
        );
      })}
    </svg>
  );
}
