# Spare: Building the World's Largest Phone Rental Market

Real phones by the minute for the AI agents of 2027, built as a Bittensor subnet.

*The Checkpoint 1 proposal for the 2026 Bittensor Global Hackathon, Track 1 (Build a Subnet), submitted on
8 December 2026.*

| 3¢ | 85% | $1.6M | 0 |
|---|---|---|---|
| per phone minute, by card or TAO | below Google's price from April 2027 | a year from 1,000 phones at 10% use | phones owned by Spare |

## Every AI agent will need a phone

2027 will be the year of agents, and agents need real phones. The apps people use to ride, eat, bank and shop
were built for phones, and most offer agents no API. Gemini already operates such apps for people in five
countries, and Gartner expects app use to fall 25% by 2027 as AI assistants do the work.

Emulators cannot do it. Apps like Uber and Stripe check Google's device integrity verdict, which emulators fail,
and leading AI labs now train their phone agents on real devices. Yet real phones are scarce. Amazon says real
device testing is limited by availability, and Google will raise its real phone price from $5 to $12 an hour in
April 2027.

## Why 2027

![Why the window opens in 2027](diagrams/timeline_compact.png)

Three forces meet next year. Agents move onto phones, phone clouds raise prices, and every Firebase Test Lab
customer must move before it shuts on 30 September 2027. Renting browsers to agents already made one company an
estimated $45M in 2026. Phones are next.

## Spare is the Lium of phones

Lium rents GPUs on Bittensor and earned $2.7M from 2,394 customers in one month. Spare does the same for phones.
Miners plug racks of real Android phones into Spare from anywhere in the world. Renters take a phone by the
minute through one API or MCP server, pay by card or TAO, and get a live screen with full automation. Spare owns
no phones, so supply grows as fast as miners plug them in.

![How Spare runs on Bittensor](diagrams/system_compact.png)

## Why Spare works as a Bittensor subnet

A subnet works when validators can check the work cheaply and cheating costs more than it pays. Spare is built
on both.

**Miner score = paid minutes × demand weight × reliability**

Demand weight pays up to three times more for phones renters ask for but cannot get. A smaller pool pays
verified phones on standby, so supply grows before demand.

| How a miner could cheat | Why it fails on Spare |
|---|---|
| Pass off an emulator or a rooted phone | Each phone signs a fresh validator challenge with its hardware key every day. Google's certificate chain, checked against its revocation list, proves the model, a locked bootloader and an untouched system. |
| Register one phone twice | The proof carries the phone's serial, kept only as a hash, so every phone counts once. |
| Go offline or serve slow phones | Validators rent like customers, with hidden test jobs that look exactly like paid work. Below 90% reliability a miner earns no usage rewards. |
| Rent its own phones to farm rewards | Usage rewards are capped at the day's buybacks, which are smaller than what renters paid, so self renting always loses money. |
| Fake usage or copy weights | The gateway signs every session and posts an hourly hash on chain, validators match buybacks to revenue, and weights use commit and reveal. |

Revenue closes the loop. Most of what renters pay buys back the Spare token every day, and Bittensor pays
emissions by token price, so every rental funds more phones. Unlike a phone cloud, Spare never buys a device,
because miners bring their own.

## The business case

A used Android phone that passes Spare's checks costs $100 to $200 and under $25 a month to run. At 3 cents a
minute and 10% use it earns about $130 a month.

| Offer | Price per real phone |
|---|---|
| Spare | 3 cents a minute ($1.80 an hour) |
| Google, from April 2027 | 20 cents a minute ($12 an hour) |
| Amazon | 17 cents a minute ($10.20 an hour) |
| Phone startups for AI agents | $60 to $200 a month |

The leading testing cloud alone serves 50,000 teams and expects over $300M in 2026 revenue. At 10% use, 1,000
phones bring in $1.6M a year, 10,000 phones $15.6M and 50,000 phones $78M.

## Go to market

1. AI agent builders and labs, who rent many phones at once. Spare's MCP server lets any agent rent a phone in
   one call.
2. App teams leaving Firebase Test Lab, through a standard Appium endpoint at a fraction of Google's new price.
3. Bittensor's own builders, who already rent compute on subnets by card and TAO.

By 22 December two real phones run with hardware proofs, hidden tests and an agent renting over MCP. Spare goes
live on testnet by 12 January and on mainnet in 2027.

## Built to stay clean

Renters only get a remote screen inside a throwaway Android user, deleted after every session. Phones launch
without SIM cards, traffic leaves through Spare's network filter, and the rules ban mass account creation, fake
people and fake engagement. Spare keeps only technical data.

## Why Spare wins

Every agent will need a phone. Spare supplies them at a fraction of today's price, with Bittensor paying for
supply and validators proving every device. That is how Spare becomes the world's largest phone rental market.

---

Sources: [Google DDP](https://cloud.google.com/products/developer-device-platform),
[Firebase Test Lab](https://firebase.google.com/docs/test-lab/migrate-faq),
[AWS Device Farm](https://aws.amazon.com/about-aws/whats-new/2026/11/device-farm-virtual-devices/),
[Play Integrity](https://developer.android.com/google/play/integrity/verdicts),
[Gemini](https://blog.google/innovation-and-ai/products/gemini-app/android-multi-step-tasks/),
[Gartner](https://www.gartner.com/en/newsroom/press-releases/2025-01-15-gartner-predicts-mobile-app-usage-will-decrease-25-percent),
[BrowserStack](https://india.entrepreneur.com/news-and-trends/browserstack-announces-usd-125-mn-esop-and-share-buyback/501794),
[Browserbase (Sacra)](https://sacra.com/c/browserbase),
[Lium (Blockonomi)](https://blockonomi.com/bittensor-subnets-hit-34-6m-annualized-revenue-from-real-customers/),
[Xiaomi-GUI-0](https://arxiv.org/abs/2606.31410),
[Qwen UI agent](https://arxiv.org/html/2607.28227)
