import Link from "next/link";

import { Footer } from "@/components/Footer";
import { Header } from "@/components/Header";

export default function NotFound() {
  return (
    <>
      <Header />
      <main className="mx-auto flex min-h-[calc(100svh-60px)] max-w-[1200px] flex-col justify-center px-4 sm:px-6 lg:px-8">
        <p className="num text-[96px]">404</p>
        <h1 className="h-section mt-4">
          This page does not exist. <span className="text-silver">The phones do.</span>
        </h1>
        <Link href="/" className="btn btn-ink mt-10 self-start">
          Back to Spare
        </Link>
      </main>
      <Footer />
    </>
  );
}
