import type { MetadataRoute } from "next";

export default function robots(): MetadataRoute.Robots {
  if (process.env.NOINDEX === "1") return { rules: { userAgent: "*", disallow: "/" } };
  const site = process.env.SITE_URL ?? "http://localhost:3400";
  return { rules: { userAgent: "*", allow: "/", disallow: ["/console/api/", "/api/"] }, sitemap: `${site}/sitemap.xml` };
}
