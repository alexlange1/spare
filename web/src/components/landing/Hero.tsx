import Link from "next/link";

import { LiveLine } from "@/components/LiveLine";
import { PhoneFrame } from "@/components/PhoneFrame";
import type { NetworkSnapshot } from "@/lib/network";
import { SITE } from "@/lib/site";

import { SessionMeter } from "./SessionMeter";

/** First screen: the headline, one lead line, two actions and one phone. Sized to fit 727 px. */
export function Hero({ snapshot }: { snapshot: NetworkSnapshot }) {
  return (
    <section className="mx-auto grid grid-cols-1 min-h-[calc(100svh-60px)] max-w-[1200px] items-center gap-12 px-4 py-14 sm:px-6 md:grid-cols-[1fr_auto] md:gap-16 md:py-10 lg:px-8">
      <div className="rise max-w-[720px]">
        <h1 className="h-hero">
          Building the world&apos;s largest <span className="text-silver">phone rental market</span>
        </h1>
        <p className="lead mt-7 max-w-[520px]">{SITE.description}</p>
        <div className="mt-9 flex flex-wrap items-center gap-x-7 gap-y-4">
          <Link href="/console" className="btn btn-ink">
            Rent a phone
          </Link>
          <Link href="/docs/miners" className="link text-[15px]">
            Run a phone rack
          </Link>
        </div>
        <LiveLine snapshot={snapshot} className="mt-10" />
      </div>
      <div className="rise mx-auto md:mx-0" style={{ animationDelay: "120ms" }}>
        <PhoneFrame style={{ width: "min(272px, 33svh, 62vw)" }}>
          <SessionMeter />
        </PhoneFrame>
      </div>
    </section>
  );
}
