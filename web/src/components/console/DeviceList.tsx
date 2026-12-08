"use client";

import { useEffect, useMemo, useState } from "react";

import { consoleApi } from "@/lib/console/client";
import { countryName, formatPricePerMinute } from "@/lib/format";
import type { Lease, Offer } from "@/lib/protocol";

type Load = { state: "loading" } | { state: "ready"; offers: Offer[] } | { state: "error"; message: string };

const MINUTE_CHOICES = [5, 10, 30, 60] as const;

/** The phones this key can rent now, with one Rent action per phone. */
export function DeviceList({ onRented }: { onRented: (lease: Lease) => void }) {
  const [load, setLoad] = useState<Load>({ state: "loading" });
  const [reload, setReload] = useState(0);
  const [minutes, setMinutes] = useState<number>(10);
  const [model, setModel] = useState("");
  const [renting, setRenting] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    void consoleApi.devices().then((result) => {
      if (!current) return;
      setLoad(result.ok ? { state: "ready", offers: result.data } : { state: "error", message: result.message });
    });
    return () => {
      current = false;
    };
  }, [reload]);

  const fetchOffers = () => setReload((n) => n + 1);

  const offers = useMemo(() => (load.state === "ready" ? load.offers : []), [load]);
  const models = useMemo(() => [...new Set(offers.map((o) => o.model))].sort(), [offers]);
  const shown = offers.filter((o) => (model ? o.model === model : true));

  async function rent(offer: Offer) {
    setRenting(offer.device_pub);
    setError(null);
    const result = await consoleApi.rent(offer.device_pub, minutes);
    setRenting(null);
    if (result.ok) onRented(result.data);
    else {
      setError(result.message);
      fetchOffers();
    }
  }

  return (
    <div className="mx-auto flex h-full w-full max-w-[880px] flex-col px-4 py-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h1 className="h-section">Phones</h1>
        <div className="flex flex-wrap items-center gap-3 text-[15px]">
          <label className="flex items-center gap-2">
            <span className="text-grey">Model</span>
            <select className="input h-9 w-auto py-0" value={model} onChange={(e) => setModel(e.target.value)}>
              <option value="">Any</option>
              {models.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </label>
          <label className="flex items-center gap-2">
            <span className="text-grey">Up to</span>
            <select className="input h-9 w-auto py-0" value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
              {MINUTE_CHOICES.map((m) => (
                <option key={m} value={m}>
                  {m} min
                </option>
              ))}
            </select>
          </label>
          <button type="button" className="btn btn-soft btn-sm" onClick={fetchOffers}>
            Refresh
          </button>
        </div>
      </div>
      {error && (
        <p role="alert" className="mt-4 text-[15px] text-alert">
          {error}
        </p>
      )}
      <div
        className="mt-6 min-h-0 flex-1 overflow-y-auto overscroll-contain"
        tabIndex={0}
        role="region"
        aria-label="Phones you can rent"
      >
        {load.state === "loading" && <p className="py-4 text-grey">Asking the gateway for phones…</p>}
        {load.state === "error" && (
          <p className="py-4 text-grey">
            {load.message}{" "}
            <button type="button" className="link" onClick={fetchOffers}>
              Try again
            </button>
          </p>
        )}
        {load.state === "ready" && shown.length === 0 && (
          <p className="py-4 text-grey">No phone is free right now. Phones come back as other rentals end.</p>
        )}
        {shown.length > 0 && (
          <ul className="hairline border-y border-line">
            {shown.map((offer) => {
              const rentable = offer.status === "available";
              return (
                <li key={offer.device_pub} className="flex flex-wrap items-center justify-between gap-4 py-4">
                  <div className="min-w-0">
                    <p className="font-semibold">
                      {offer.manufacturer} {offer.model}
                    </p>
                    <p className="text-[15px] text-grey">
                      Android {offer.android_release} · {countryName(offer.country)} · {offer.screen.width}×
                      {offer.screen.height}
                    </p>
                  </div>
                  <div className="flex items-center gap-5">
                    <span className="num text-[20px]">{formatPricePerMinute(offer.price_uusd_per_min)}/min</span>
                    <button
                      type="button"
                      className="btn btn-ink btn-sm"
                      disabled={!rentable || renting !== null}
                      onClick={() => void rent(offer)}
                    >
                      {renting === offer.device_pub ? "Renting" : rentable ? "Rent" : offer.status}
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
