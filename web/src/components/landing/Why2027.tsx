import { Section, TwoTone } from "@/components/Section";
import { SOURCES, WHY_2027 } from "@/lib/site";

export function Why2027() {
  return (
    <Section id="why-2027" label="Why 2027">
      <div className="grid grid-cols-1 gap-12 md:grid-cols-[minmax(0,5fr)_minmax(0,7fr)] md:gap-16">
        <TwoTone ink="Every AI agent will need a phone." silver="Three forces meet in 2027." className="md:sticky md:top-[100px] md:self-start" />
        <div>
          <ul className="hairline border-y border-line">
            {WHY_2027.map((row) => (
              <li key={row.title} className="grid grid-cols-1 gap-2 py-6 sm:grid-cols-[200px_1fr] sm:gap-8">
                <h3 className="font-semibold">{row.title}</h3>
                <p className="text-grey">{row.body}</p>
              </li>
            ))}
          </ul>
          <p className="mt-5 text-[13px] leading-relaxed text-grey">{SOURCES}</p>
        </div>
      </div>
    </Section>
  );
}
