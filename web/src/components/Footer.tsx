import Link from "next/link";

import { DOCS_NAV, NAV } from "@/lib/site";

import { Wordmark } from "./Wordmark";

/** Footer: wordmark, the site's pages and the docs. No social links until the accounts exist. */
export function Footer() {
  return (
    <footer className="border-t border-line">
      <div className="mx-auto grid grid-cols-1 max-w-[1200px] gap-10 px-4 py-14 sm:px-6 md:grid-cols-[1fr_auto_auto] md:gap-20 lg:px-8">
        <div>
          <Wordmark />
          <p className="mt-4 max-w-[320px] text-[15px] text-grey">
            Real phones by the minute for AI agents. Spare is a Bittensor subnet.
          </p>
        </div>
        <nav aria-label="Site" className="flex flex-col gap-3 text-[15px]">
          {NAV.map((item) => (
            <Link key={item.href} href={item.href} className="text-grey hover:text-ink">
              {item.label}
            </Link>
          ))}
        </nav>
        <nav aria-label="Docs" className="flex flex-col gap-3 text-[15px]">
          {DOCS_NAV.slice(1).map((item) => (
            <Link key={item.href} href={item.href} className="text-grey hover:text-ink">
              {item.label}
            </Link>
          ))}
        </nav>
      </div>
    </footer>
  );
}
