import { DocsNav } from "@/components/docs/DocsNav";

export default function DocsLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="mx-auto grid grid-cols-1 max-w-[1200px] gap-8 px-4 pb-24 pt-8 sm:px-6 md:grid-cols-[200px_minmax(0,1fr)] md:gap-16 md:pt-14 lg:px-8">
      <DocsNav />
      <article className="prose min-w-0">{children}</article>
    </div>
  );
}
