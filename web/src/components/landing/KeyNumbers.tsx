import { KEY_NUMBERS } from "@/lib/site";

/** The one stat band on the page: four numbers on a hairline row, no boxes. */
export function KeyNumbers() {
  return (
    <section aria-label="Spare in numbers" className="border-y border-line">
      <dl className="mx-auto grid max-w-[1200px] grid-cols-2 px-4 sm:px-6 md:grid-cols-4 lg:px-8">
        {KEY_NUMBERS.map((item, i) => (
          <div
            key={item.value}
            className={`py-9 pr-6 md:py-11 ${i % 2 === 1 ? "pl-6 border-l border-line" : ""} ${
              i >= 2 ? "border-t border-line md:border-t-0" : ""
            } ${i === 2 ? "md:pl-6 md:border-l" : ""}`}
          >
            <dt className="sr-only">{item.label}</dt>
            <dd className="num text-[44px] md:text-[56px]">{item.value}</dd>
            <dd className="mt-3 max-w-[220px] text-[15px] leading-snug text-grey">{item.label}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
