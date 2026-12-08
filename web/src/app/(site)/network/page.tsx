import type { Metadata } from "next";

import { Dashboard } from "@/components/network/Dashboard";
import { getNetworkSnapshot } from "@/lib/network-server";

export const metadata: Metadata = {
  title: "Network",
  description: "Spare's phones, countries, minutes and validator verdicts, live from the gateway.",
};

// Server-rendered with the snapshot every 10 s; the page then keeps itself current from /api/network.
export const revalidate = 10;

export default async function NetworkPage() {
  return <Dashboard initial={await getNetworkSnapshot()} />;
}
