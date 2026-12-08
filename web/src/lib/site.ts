// Site copy that carries numbers. Every figure here comes from the CP1 proposal (docs/spare_gdoc_v5.html);
// tests/pitch.test.ts checks each one against that file.

export const SITE = {
  name: "Spare",
  title: "Building the world's largest phone rental market",
  description: "Real phones by the minute for the AI agents of 2027, built as a Bittensor subnet.",
} as const;

export const NAV = [
  { href: "/network", label: "Network" },
  { href: "/docs", label: "Docs" },
  { href: "/console", label: "Console" },
] as const;

export const DOCS_NAV = [
  { href: "/docs", label: "Overview" },
  { href: "/docs/renter-api", label: "Renter API" },
  { href: "/docs/mcp", label: "MCP" },
  { href: "/docs/miners", label: "Miner setup" },
  { href: "/docs/validators", label: "Validator setup" },
  { href: "/docs/acceptable-use", label: "Acceptable use" },
] as const;

export const KEY_NUMBERS = [
  { value: "3¢", label: "per phone minute, by card or TAO" },
  { value: "85%", label: "below Google's price from April 2027" },
  { value: "$1.6M", label: "a year from 1,000 phones at 10% use" },
  { value: "0", label: "phones owned by Spare" },
] as const;

export const WHY_2027 = [
  {
    title: "Agents move onto phones",
    body: "The apps people use to ride, eat, bank and shop were built for phones, and most offer agents no API. Gemini already operates such apps for people in five countries, and Gartner expects app use to fall 25% by 2027 as AI assistants do the work.",
  },
  {
    title: "Emulators cannot do it",
    body: "Apps like Uber and Stripe check Google's device integrity verdict, which emulators fail, and leading AI labs now train their phone agents on real devices.",
  },
  {
    title: "Phone clouds raise prices",
    body: "Real phones are scarce. Amazon says real device testing is limited by availability, and Google will raise its real phone price from $5 to $12 an hour in April 2027.",
  },
  {
    title: "Firebase Test Lab shuts",
    body: "Every Firebase Test Lab customer must move before it shuts on 30 September 2027. Renting browsers to agents already made one company an estimated $45M in 2026. Phones are next.",
  },
] as const;

export const SOURCES =
  "Sources: Google DDP, Firebase Test Lab, AWS Device Farm, Play Integrity, Gemini, Gartner, BrowserStack, Browserbase (Sacra), Lium (Blockonomi), Xiaomi-GUI-0, Qwen UI agent.";

export const LIUM_LINE =
  "Lium rents GPUs on Bittensor and earned $2.7M from 2,394 customers in one month. Spare does the same for phones.";

export const HOW_IT_WORKS = [
  {
    title: "Miners plug in phones",
    body: "Miners plug racks of real Android phones into Spare from anywhere in the world. Spare owns no phones, so supply grows as fast as miners plug them in.",
  },
  {
    title: "Validators prove every phone",
    body: "Each phone signs a fresh validator challenge with its hardware key every day. Google's certificate chain proves the model, a locked bootloader and an untouched system. Hidden test jobs look exactly like paid work.",
  },
  {
    title: "Renters take a phone by the minute",
    body: "One API or MCP server, card or TAO, a live screen and full automation. The phone itself signs every minute it serves.",
  },
] as const;

export const MINER_FACTS = [
  { label: "A used Android phone that passes Spare's checks", value: "$100 to $200" },
  { label: "Running cost", value: "under $25 a month" },
  { label: "Miner score", value: "paid minutes × demand weight × reliability" },
  { label: "Below 90% reliability", value: "no usage rewards" },
  { label: "Verified phones on standby", value: "paid from a smaller pool" },
] as const;

export const PRICING = [
  { offer: "Spare", perMinute: "3¢ a minute", perHour: "$1.80 an hour" },
  { offer: "Google, from April 2027", perMinute: "20¢ a minute", perHour: "$12 an hour" },
  { offer: "Amazon", perMinute: "17¢ a minute", perHour: "$10.20 an hour" },
  { offer: "Phone startups for AI agents", perMinute: "", perHour: "$60 to $200 a month" },
] as const;

export const SCALE_LINE =
  "At 10% use, 1,000 phones bring in $1.6M a year, 10,000 phones $15.6M and 50,000 phones $78M.";

export const CLEAN_RULES = [
  { title: "A throwaway Android user", body: "Renters only get a remote screen inside a fresh Android user, deleted after every session." },
  { title: "No SIM cards", body: "Phones launch without SIM cards, so there are no calls and no text messages." },
  { title: "A network filter", body: "All traffic leaves through Spare's network filter." },
  { title: "Banned uses", body: "Mass account creation, fake people and fake engagement are banned." },
  { title: "Technical data only", body: "Spare keeps only technical data. Renters are API keys, miners are hotkeys." },
] as const;

export const MILESTONES =
  "By 22 December two real phones run with hardware proofs, hidden tests and an agent renting over MCP. Spare goes live on testnet by 12 January and on mainnet in 2027.";

export const FAQ = [
  {
    q: "Is it a real phone?",
    a: "Yes. Every Spare phone is a physical Android phone in a miner's rack. It proves itself with its hardware key: Google's certificate chain shows the model, a locked bootloader and an untouched system. Emulators and rooted phones fail that check.",
  },
  {
    q: "Which models and countries?",
    a: "Whatever miners plug in, from Android 12 up. The Network page lists every model and country online right now, and you can rent by model, country and minimum Android version.",
  },
  {
    q: "How is a phone proven genuine?",
    a: "Each phone signs a fresh validator challenge with its hardware key every day, and answers random challenges in between. Validators check Google's certificate chain against its revocation list. The proof carries the phone's serial, which only validators see and which is stored as a hash, so every phone counts once.",
  },
  {
    q: "What can't I do on a Spare phone?",
    a: "There is no SIM, so no calls or text messages. There is no shell access, location mocking or screen recording. Mass account creation, fake people and fake engagement are banned.",
  },
  {
    q: "How do miners get paid?",
    a: "In Bittensor emissions, by score: paid minutes × demand weight × reliability. Validators rent like customers with hidden test jobs, and below 90% reliability a miner earns no usage rewards. Usage rewards are capped at the day's buybacks, so renting your own phones always loses money.",
  },
  {
    q: "How do I pay?",
    a: "By card or TAO, into a prepaid balance. A rental reserves its maximum length up front and bills only the minutes the phone actually served, as signed by the phone. Setting a phone up is not billed.",
  },
  {
    q: "Is my session private?",
    a: "Each session runs in a fresh Android user that is deleted when you release the phone. Renters are pseudonymous API keys, and the public ledger only shows weekly pseudonyms. Treat it like a clean shared device: the phone itself sits in a miner's rack.",
  },
  {
    q: "When does it go live?",
    a: MILESTONES,
  },
] as const;
