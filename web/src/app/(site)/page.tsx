import { Faq } from "@/components/landing/Faq";
import { ForAgents } from "@/components/landing/ForAgents";
import { ForMiners } from "@/components/landing/ForMiners";
import { Hero } from "@/components/landing/Hero";
import { HowItWorks } from "@/components/landing/HowItWorks";
import { KeyNumbers } from "@/components/landing/KeyNumbers";
import { NetworkLive } from "@/components/landing/NetworkLive";
import { Pricing } from "@/components/landing/Pricing";
import { StayClean } from "@/components/landing/StayClean";
import { Why2027 } from "@/components/landing/Why2027";
import { gatewayPublicUrl } from "@/lib/env";
import { getNetworkSnapshot } from "@/lib/network-server";

// Static page, re-rendered at most every 10 s with the live network numbers (no client-side loading).
export const revalidate = 10;

export default async function HomePage() {
  const snapshot = await getNetworkSnapshot();
  const gatewayUrl = gatewayPublicUrl() ?? "https://<gateway>";
  return (
    <>
      <Hero snapshot={snapshot} />
      <KeyNumbers />
      <Why2027 />
      <HowItWorks />
      <ForAgents gatewayUrl={gatewayUrl} />
      <ForMiners />
      <Pricing />
      <NetworkLive snapshot={snapshot} />
      <StayClean />
      <Faq />
    </>
  );
}
