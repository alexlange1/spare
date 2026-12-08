import type { MDXComponents } from "mdx/types";
import Link from "next/link";
import type { AnchorHTMLAttributes, ReactNode } from "react";

import { CodeBlock } from "@/components/CodeBlock";
import { ScrollX } from "@/components/ScrollX";

function Anchor({ href = "", children, ...rest }: AnchorHTMLAttributes<HTMLAnchorElement>) {
  if (href.startsWith("/") || href.startsWith("#")) {
    return (
      <Link href={href} {...rest}>
        {children}
      </Link>
    );
  }
  return (
    <a href={href} target="_blank" rel="noreferrer" {...rest}>
      {children}
    </a>
  );
}

const components: MDXComponents = {
  a: Anchor,
  pre: ({ children }: { children?: ReactNode }) => <CodeBlock>{children}</CodeBlock>,
  table: ({ children }: { children?: ReactNode }) => (
    <ScrollX label="Table" className="my-5">
      <table className="min-w-[560px]">{children}</table>
    </ScrollX>
  ),
};

/** Required by @next/mdx in the App Router: maps markdown elements to the house components. */
export function useMDXComponents(): MDXComponents {
  return components;
}
