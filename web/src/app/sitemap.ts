import type { MetadataRoute } from "next";

import { DOCS_NAV } from "@/lib/site";

export default function sitemap(): MetadataRoute.Sitemap {
  const site = process.env.SITE_URL ?? "http://localhost:3400";
  const paths = ["/", "/network", "/console", ...DOCS_NAV.map((item) => item.href)];
  return paths.map((path) => ({ url: `${site}${path}` }));
}
