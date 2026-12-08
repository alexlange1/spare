import type { ReactNode } from "react";

/** A page section on the 1200 px grid. */
export function Section({
  id,
  children,
  className = "",
  label,
}: {
  id?: string;
  children: ReactNode;
  className?: string;
  label?: string;
}) {
  return (
    <section id={id} aria-label={label} className={`mx-auto max-w-[1200px] px-4 py-20 sm:px-6 md:py-24 lg:px-8 ${className}`}>
      {children}
    </section>
  );
}

/** Two-tone section heading: the first sentence in ink, the second in silver. */
export function TwoTone({ ink, silver, as: Tag = "h2", className = "" }: { ink: string; silver?: string; as?: "h1" | "h2"; className?: string }) {
  return (
    <Tag className={`${Tag === "h1" ? "h-hero" : "h-section"} ${className}`}>
      {ink}
      {silver && (
        <>
          {" "}
          <span className="text-silver">{silver}</span>
        </>
      )}
    </Tag>
  );
}
