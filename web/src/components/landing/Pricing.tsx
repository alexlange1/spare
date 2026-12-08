import { ScrollX } from "@/components/ScrollX";
import { Section, TwoTone } from "@/components/Section";
import { PRICING, SCALE_LINE } from "@/lib/site";

/** One table: Spare in ink, everyone else in grey. */
export function Pricing() {
  return (
    <Section id="pricing" label="Pricing">
      <TwoTone ink="A real phone for 3 cents a minute." silver="85% below Google's price from April 2027." className="max-w-[860px]" />
      <ScrollX label="Price comparison" className="mt-12">
        <table className="w-full min-w-[560px] border-collapse text-left">
          <thead>
            <tr className="text-[13px] text-grey">
              <th scope="col" className="pb-3 font-semibold">Real phone</th>
              <th scope="col" className="pb-3 font-semibold">Per minute</th>
              <th scope="col" className="pb-3 font-semibold">Per hour or month</th>
            </tr>
          </thead>
          <tbody>
            {PRICING.map((row, i) => (
              <tr key={row.offer} className={`border-t border-line ${i === 0 ? "text-ink" : "text-grey"}`}>
                <th scope="row" className={`py-5 pr-6 font-semibold ${i === 0 ? "" : "font-medium"}`}>
                  {row.offer}
                </th>
                <td className={`num py-5 pr-6 ${i === 0 ? "text-[32px]" : "text-[24px]"}`}>{row.perMinute}</td>
                <td className="py-5">{row.perHour}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollX>
      <div className="mt-8 flex flex-col gap-2 border-t border-line pt-6 text-[15px] text-grey md:flex-row md:justify-between md:gap-10">
        <p className="text-ink">Card or TAO. Billed by the minute. Setting a phone up is free.</p>
        <p>{SCALE_LINE}</p>
      </div>
    </Section>
  );
}
