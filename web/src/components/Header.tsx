"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";

import { NAV } from "@/lib/site";

import { Wordmark } from "./Wordmark";

function isActive(pathname: string, href: string): boolean {
  return pathname === href || pathname.startsWith(`${href}/`);
}

/** Sticky header: wordmark, three links and one black pill. The hairline appears once the page scrolls. */
export function Header() {
  const pathname = usePathname();
  const [scrolled, setScrolled] = useState(false);
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  return (
    <header
      className={`sticky top-0 z-40 bg-bg/90 backdrop-blur-xl transition-[border-color] duration-200 border-b ${
        scrolled || open ? "border-line" : "border-transparent"
      }`}
    >
      <div className="mx-auto flex h-[60px] max-w-[1200px] items-center justify-between px-4 sm:px-6 lg:px-8">
        <Wordmark />
        <nav aria-label="Main" className="hidden items-center gap-8 md:flex">
          {NAV.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              aria-current={isActive(pathname, item.href) ? "page" : undefined}
              className={`text-[15px] font-medium transition-colors hover:text-ink ${
                isActive(pathname, item.href) ? "text-ink" : "text-grey"
              }`}
            >
              {item.label}
            </Link>
          ))}
          <Link href="/console" className="btn btn-ink btn-sm">
            Rent a phone
          </Link>
        </nav>
        <button
          type="button"
          className="btn btn-soft btn-sm md:hidden"
          aria-expanded={open}
          aria-controls="mobile-nav"
          onClick={() => setOpen((v) => !v)}
        >
          {open ? "Close" : "Menu"}
        </button>
      </div>
      {open && (
        <nav id="mobile-nav" aria-label="Main" className="hairline border-t border-line px-4 pb-4 md:hidden">
          {NAV.map((item) => (
            <Link key={item.href} href={item.href} onClick={() => setOpen(false)} className="block py-3 text-[17px] font-medium">
              {item.label}
            </Link>
          ))}
          <div className="pt-4">
            <Link href="/console" onClick={() => setOpen(false)} className="btn btn-ink w-full">
              Rent a phone
            </Link>
          </div>
        </nav>
      )}
    </header>
  );
}
