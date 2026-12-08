import { Section, TwoTone } from "@/components/Section";
import { HOW_IT_WORKS, LIUM_LINE } from "@/lib/site";

export function HowItWorks() {
  return (
    <Section id="how-it-works" label="How it works">
      <div className="max-w-[760px]">
        <TwoTone ink="Spare is the Lium of phones." silver="Miners bring the phones, validators prove them." />
        <p className="lead mt-6 max-w-[600px]">{LIUM_LINE}</p>
      </div>
      <ol className="panel mt-12 grid grid-cols-1 md:grid-cols-3">
        {HOW_IT_WORKS.map((step, i) => (
          <li
            key={step.title}
            className={`p-7 md:p-9 ${i > 0 ? "border-t border-line md:border-l md:border-t-0" : ""}`}
          >
            <h3 className="h-card">{step.title}</h3>
            <p className="mt-4 text-[16px] text-grey">{step.body}</p>
          </li>
        ))}
      </ol>
    </Section>
  );
}
