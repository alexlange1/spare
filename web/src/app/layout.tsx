import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";

import { SITE } from "@/lib/site";

import "./globals.css";

// Inter Tight (OFL), the face the apps use for headlines and numbers; latin subset, variable 100–900.
const interTight = localFont({
  src: "../../node_modules/@fontsource-variable/inter-tight/files/inter-tight-latin-wght-normal.woff2",
  weight: "100 900",
  variable: "--font-inter-tight",
  display: "swap",
});

const siteUrl = process.env.SITE_URL ?? "http://localhost:3400";

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: { default: `${SITE.name}: ${SITE.title}`, template: `%s · ${SITE.name}` },
  description: SITE.description,
  applicationName: SITE.name,
  openGraph: { type: "website", siteName: SITE.name, title: SITE.title, description: SITE.description, locale: "en_US" },
  // Metadata key is the HTML meta name; everything a person reads says X.
  twitter: { card: "summary_large_image", title: SITE.title, description: SITE.description },
  // The temporary deployment address stays out of search engines (NOINDEX=1, see robots.ts).
  ...(process.env.NOINDEX === "1" ? { robots: { index: false, follow: false } } : {}),
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#ffffff" },
    { media: "(prefers-color-scheme: dark)", color: "#000000" },
  ],
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={interTight.variable}>
      {/* Browser extensions write attributes onto <body> before hydration. */}
      <body suppressHydrationWarning>{children}</body>
    </html>
  );
}
