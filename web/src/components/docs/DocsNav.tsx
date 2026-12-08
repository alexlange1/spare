"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { ScrollX } from "@/components/ScrollX";
import { DOCS_NAV } from "@/lib/site";

/** Docs navigation: a sticky column on wide screens, a scrolling row of links on phones. */
export function DocsNav() {
  const pathname = usePathname();
  const links = DOCS_NAV.map((item) => {
    const active = pathname === item.href;
    return (
      <Link
        key={item.href}
        href={item.href}
        aria-current={active ? "page" : undefined}
        className={`whitespace-nowrap rounded-full px-3 py-1.5 text-[15px] transition-colors md:block md:rounded-[10px] ${
          active ? "bg-panel font-semibold text-ink" : "text-grey hover:text-ink"
        }`}
      >
        {item.label}
      </Link>
    );
  });
  return (
    <>
      <nav aria-label="Docs" className="sticky top-[84px] hidden self-start md:block">
        <p className="px-3 pb-3 text-[13px] font-semibold text-grey">Docs</p>
        <div className="flex flex-col gap-0.5">{links}</div>
      </nav>
      <nav aria-label="Docs" className="md:hidden">
        <ScrollX label="Docs pages" className="-mx-4 px-4">
          <div className="flex gap-1">{links}</div>
        </ScrollX>
      </nav>
    </>
  );
}
