import { Section, TwoTone } from "@/components/Section";
import { FAQ } from "@/lib/site";

export function Faq() {
  return (
    <Section id="faq" label="Questions">
      <div className="grid grid-cols-1 gap-12 md:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] md:gap-16">
        <TwoTone ink="Questions." silver="Short answers." className="md:sticky md:top-[100px] md:self-start" />
        <div className="faq hairline border-y border-line">
          {FAQ.map((item) => (
            <details key={item.q}>
              <summary>{item.q}</summary>
              <p className="max-w-[620px] pb-6 text-grey">{item.a}</p>
            </details>
          ))}
        </div>
      </div>
    </Section>
  );
}
