import Link from "next/link";

/** The plain lowercase wordmark used until a logo is chosen. */
export function Wordmark({ className = "" }: { className?: string }) {
  return (
    <Link href="/" aria-label="Spare home" className={`display text-[24px] font-medium leading-none ${className}`}>
      spare
    </Link>
  );
}
