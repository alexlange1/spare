import { getNetworkSnapshot } from "@/lib/network-server";

// One upstream hit per 10 s for every visitor together (Next data cache + CDN). The value must stay a
// literal: Next reads it statically.
export const revalidate = 10;

/** ``GET /api/network``: the merged live snapshot. Always 200; each source carries its own state. */
export async function GET(): Promise<Response> {
  const snapshot = await getNetworkSnapshot();
  return Response.json(snapshot, {
    headers: { "Cache-Control": "public, s-maxage=10, stale-while-revalidate=60" },
  });
}
