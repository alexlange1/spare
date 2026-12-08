import type { Metadata } from "next";

import { Console, type ConsoleSetup } from "@/components/console/Console";
import { consoleConfigured, readApiKey } from "@/lib/console/session";
import { gatewayUrl } from "@/lib/env";

export const metadata: Metadata = {
  title: "Console",
  description: "Rent a real Android phone and use it live in your browser.",
  robots: { index: false },
};

// Reads the session cookie, so it renders per request.
export const dynamic = "force-dynamic";

async function consoleSetup(): Promise<ConsoleSetup> {
  return {
    gatewayConfigured: gatewayUrl() !== null,
    sessionsConfigured: consoleConfigured(),
    signedIn: (await readApiKey()) !== null,
    renderedMs: Date.now(),
  };
}

export default async function ConsolePage() {
  return <Console setup={await consoleSetup()} />;
}
