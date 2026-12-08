import Link from "next/link";

import { Section, TwoTone } from "@/components/Section";
import { CLEAN_RULES } from "@/lib/site";

export function StayClean() {
  return (
    <Section id="clean" label="Built to stay clean">
      <div className="grid grid-cols-1 gap-12 md:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] md:gap-16">
        <div className="md:sticky md:top-[100px] md:self-start">
          <TwoTone ink="Built to stay clean." silver="Real phones for real work." />
          <Link href="/docs/acceptable-use" className="link mt-8 inline-block text-[15px]">
            Read the acceptable use rules
          </Link>
        </div>
        <ul className="hairline border-y border-line">
          {CLEAN_RULES.map((rule) => (
            <li key={rule.title} className="grid grid-cols-1 gap-1 py-5 sm:grid-cols-[220px_1fr] sm:gap-8">
              <h3 className="font-semibold">{rule.title}</h3>
              <p className="text-grey">{rule.body}</p>
            </li>
          ))}
        </ul>
      </div>
    </Section>
  );
}
