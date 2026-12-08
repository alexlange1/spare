import Link from "next/link";

import { Section, TwoTone } from "@/components/Section";
import { MINER_FACTS } from "@/lib/site";

/** For miners: one earnings figure, then the facts behind it. */
export function ForMiners() {
  return (
    <Section id="miners" label="For miners">
      <div className="grid grid-cols-1 gap-12 md:grid-cols-2 md:gap-16">
        <div>
          <TwoTone ink="Plug in a phone." silver="Earn while agents use it." />
          <p className="num mt-12 text-[88px] md:text-[112px]">$130</p>
          <p className="mt-4 max-w-[380px] text-grey">
            is about what one used Android phone earns a month at 3 cents a minute and 10% use.
          </p>
          <Link href="/docs/miners" className="btn btn-ink mt-9">
            Set up a rack
          </Link>
        </div>
        <dl className="hairline self-end border-y border-line">
          {MINER_FACTS.map((fact) => (
            <div key={fact.label} className="grid grid-cols-1 gap-1 py-5 sm:grid-cols-2 sm:gap-6">
              <dt className="text-grey">{fact.label}</dt>
              <dd className="font-medium">{fact.value}</dd>
            </div>
          ))}
          <div className="py-5 text-[15px] text-grey">
            Demand weight pays more for phones renters ask for but cannot get, so new supply goes where it is
            missing.
          </div>
        </dl>
      </div>
    </Section>
  );
}
