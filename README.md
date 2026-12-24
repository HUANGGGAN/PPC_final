# PPC email simulation setup

> 中文說明：每個檔案做什麼、目前完成的流程，請看 [PROJECT_STATUS.md](PROJECT_STATUS.md)；
> 下一版設計請看 [DESIGN.md](DESIGN.md)。

The original proposal and notes are in `docs/archive/`. The pipeline:

```text
ManageBrands.py → brands, suppliers and the allowlist in customers.db
Faker.py → customers.db + emails.txt (canary customers)
                  ↓
             SendMail.py → Mailpit SMTP :1025 (local only)
                                 ↓ HTTP API :8025
                            CatchMail.py → emails.db
                                 ↓
     legitimate.py, DetectLeak.py, DetectSource.py, DetectSender.py, DetectSimilar.py
                                 ↓
                 incidents.py → Dashboard.py (Chinese dashboard)
```

`run_demo.py` runs the whole chain in `demo/`; see `docs/DEMO.md` for the
presentation script. `data/` and `demo/` hold generated files and are not in git.

The current scope: canary customers of five fictional brands that share shop
platform, payment and logistics suppliers; a simulation of leaks at a brand or
a supplier, bought by several attackers and sent in waves; email capture; leak attribution (which brand's canaries
were hit and roughly when); source inference (a brand or which supplier
probably leaked) with cross-brand alerts; related sending-source groups; and
similar-script groups; an incident layer; and a Chinese dashboard
(`Dashboard.py`). Market sizing is in `docs/MARKET.md`.

## Simulation model

- **Brands and suppliers** (`vendors.py`, stored in the canary database):
  five fictional brands by default, each using one of two shop platforms, one
  of two payment providers and one of two logistics companies (chosen so the
  brands that get hit narrow down the supplier). The table lives in the
  `brands`, `suppliers` and `sender_domains` tables of `customers.db`; a new
  database gets the defaults, and `ManageBrands.py` adds brands, suppliers and
  allowlisted sender domains without code changes. A brand may not use the
  same three suppliers as another brand. `HOLDINGS` lists which fields each party holds: the platform
  holds everything, payment holds names, amounts and payment details, logistics
  holds recipients, addresses and tracking numbers.
- **Canaries** (`Faker.py`): every customer belongs to one brand and is one of
  four kinds: `member_only` (never orders), `buyer`, `gift` (shipped to a
  separate canary recipient) and `paid_cancelled` (paid, never shipped). Orders
  carry the platform's order ID, the payment transaction ID and the tracking
  number, each with its supplier's prefix, and the times each party first saw
  them (ordered, paid, shipped). Every brand first gets at least
  `--min-per-kind` canaries of each kind (default 5, existing ones count), so
  no kind of evidence is missing by chance; the rest of `--count` is random.
  A count too small for the minimum is spread evenly and the shortfall printed.
- **Leaks** (`SendMail.py`): each run picks `--leaks` sources among brands and
  suppliers, or `--source ID` forces them. A supplier leak exposes every brand
  using it. A source leaks only the fields it holds and the canaries it knew by
  the leak date: the platform from registration, payment from payment,
  logistics from shipping.
- **Scams** (`SendMail.py`): eight scripts, each with the fields it needs, a
  story (who it pretends to be) and allowed calls to action (link, call-back
  number, LINE ID), and two or three reworded variants. Three attackers each
  have their own From, Reply-To, Message-ID domain, X-Mailer, time zone, link
  domain, call-back number and LINE ID, and favourite scripts. An attacker uses
  any of its scripts whose needed fields the leak covers, whatever the source,
  so the story does not reveal where the data came from.
- **Legitimate notices** (`SendMail.py --notices N`): newsletters, order
  confirmations, payment receipts and shipping notices from the parties that
  hold each canary, with the `Authentication-Results` header our receiving
  server would add. `legitimate.py` leaves such mail out of every analysis
  only if its From domain is allowlisted for a party expected to know that
  canary and exactly one `Authentication-Results` header from our server
  (`mx.canaryorder.test`) shows aligned DKIM or SPF passing. Allowlisted domains
  that fail authentication are flagged as spoofed, and authenticated mail to a
  canary the sender should not know as unexpected; both stay in the analysis.
  A real receiving server must strip incoming `Authentication-Results` headers
  that claim our server's name (RFC 8601, section 5); Mailpit adds none.
- **Waves**: a leak's brands are split into `--waves` waves. With `--plan
  FILE`, the plan is saved and `--wave N` sends one wave at a time, so a demo
  can show a brand being warned before its own canaries are hit.
- **Ground truth**: `X-PPC-*` headers (template, variant, story, attacker,
  leak, source, wave), plus one JSON line per plan in `data/scenarios.jsonl`.
  Analysis must not read these; use them only to score the analysis.

## Install

Use Python 3.10 or newer from this project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

If Ubuntu reports that `ensurepip` is unavailable, install its `python3-venv`
package before creating the environment.

Mailpit is expected to be running locally with SMTP on port **1025** and its web
interface/API at [http://localhost:8025](http://localhost:8025). If it is already
running, reuse it. Otherwise, this starts a local instance bound to the loopback interface only:

```bash
docker run -d --name mailpit \
  -p 127.0.0.1:8025:8025 \
  -p 127.0.0.1:1025:1025 \
  axllent/mailpit
```

Use Mailpit's default capture behavior without SMTP forwarding or a relay.
The sender connects only to the local machine. Canary addresses are
ordinary-looking names in reserved `.test` domains (`vendors.CANARY_MAIL_DOMAINS`),
so none can belong to a real mailbox, and `SendMail.py` refuses to send to any
address outside the reserved top-level domains (`.test`, `.example`, `.invalid`,
`.localhost`) before it connects. Canaries made by an older version used public
provider domains; regenerate them. Message links also use `.test` and the
messages are marked as simulations.

## Run

### One command

```bash
python run_demo.py --reset    # setup only: canaries, 20 legitimate notices, capture; no phishing, no warnings
python -m streamlit run Dashboard.py --server.address 127.0.0.1 -- --customers-db demo/customers.db --emails-db demo/emails.db --truth demo/scenarios.jsonl
python run_demo.py            # wave 1 of a leak at platform-x, capture, source inference; reload (F5)
python run_demo.py --wave 2   # later: wave 2 of the same plan, then reload the dashboard (F5)
python run_demo.py --new-brand  # then: add the brand sunrise, plant its canaries, leak its platform platform-y
```

The step-by-step presentation script (in Chinese) is `docs/DEMO.md`.

```bash
python Experiment.py --runs 100 --out docs/EXPERIMENT.md
```

`Experiment.py` measures source inference under harsher conditions (attackers
mailing only part of a list, two or three leaks at once, fewer canaries per
kind) without Mailpit, and writes the table used on slide 11.

```bash
python BrandsExperiment.py --runs 400 --out docs/EXPERIMENT_BRANDS.md
```

`BrandsExperiment.py` grows the number of brands from 5 to 40 (same 6 suppliers,
20 canaries per brand) and measures how often the true source is found, split by
supplier leaks and brand leaks. It writes the numbers used on slide 12.

`Dashboard.py` is the Chinese dashboard for brand owners: incident overview,
incident detail with evidence, time window, recommended actions and a
downloadable report, related sending-source and similar-script groups,
supplier investigation, and the raw mail (shown as plain text only). The
sidebar's 觀看身分 switches between the operations view and one brand's view, in
which the brand sees only its own incidents and the cross-brand alerts sent to
it. `incidents.py` joins every analysis into incidents through Mailpit IDs: one
incident per inferred leak source. `--clear-mailpit` makes `run_demo.py` delete
every message in Mailpit first.

### A new brand

```bash
python ManageBrands.py --db demo/customers.db add-brand sunrise --name 日出市集 --domain sunrise-market.test --platform platform-y --payment payment-q --logistics logistics-m
python Faker.py --db demo/customers.db --email-list demo/emails.txt --brand sunrise --count 20
python ManageBrands.py --db demo/customers.db allow-sender sunrise --domain news.sunrise-market.test
python ManageBrands.py --db demo/customers.db list
```

A brand's canaries register from the day it joined (`--joined`, default
today), so a brand that joins today starts with member-only canaries.

### Step by step

Generate customers, simulate leaks and send the attackers' mail, and capture
the messages:

```bash
python Faker.py --count 100 --seed 42
python SendMail.py --seed 42 --dry-run   # optional: print the plan only
python SendMail.py --seed 42
python SendMail.py --seed 42 --notices 20   # optional: legitimate notices, to test the allowlist
python CatchMail.py
python DetectLeak.py --truth   # which brands' canaries were hit and when, scored against the ground truth
python DetectSource.py --truth # which party probably leaked, and which brands to warn
python DetectSender.py --truth # related sending-source groups, scored likewise
python DetectSimilar.py --truth # similar-script groups, scored likewise
python -m streamlit run Dashboard.py --server.address 127.0.0.1 -- --truth data/scenarios.jsonl
```

`DetectSimilar.py` compares subjects and bodies. It first replaces details
that change per recipient with placeholders (`<NAME>`, `<VENDOR>`, `<DATE>`,
`<TIME>`, `<ID>` for item, order, payment and tracking numbers, `<AMOUNT>`,
`<PAYMENT>`; with the canary table, gift recipients' names and `<ADDRESS>`),
turns the clause holding a link, call-back number or LINE ID into one `<CTA>`
slot (attackers swap the contact method but keep the script), and drops the
simulation's `[演練]` tag and footer. It then splits each text into overlapping
3-character pieces, since Chinese has no spaces between words, and scores each
pair by the Jaccard index: shared pieces over all distinct pieces, from 0 to 1.
Pairs at or above `--threshold` (default 0.6) chain into similar-script
groups. Chaining can join two unlike messages through a third, so each group
reports its lowest pair and is marked `CHAINED` when that pair is below the
threshold. The report lists each cluster's senders (the `S` groups from `DetectSender.py`), a
sender-by-cluster table, and which content several senders share. `--like
MAILPIT_ID` lists the messages most like one message, and `--truth` scores
clusters against `X-PPC-Template`.

Measured on 40 simulated runs: copies of one reworded variant score 1.00 from
the same sender and 0.78–0.88 from another (the signature differs); different
scripts score at most 0.33. **Rewordings of one script score only 0.15–0.30,
no higher than different scripts, so they are not recognised as one script**:
character overlap catches copies, not paraphrases. `--truth` precision is
therefore 100% while recall against scripts is lower. Comparing every pair
grows with the square of the message count, which is fine at this project's
scale of hundreds of messages.

`DetectSender.py` groups messages into related sending-source groups from
their headers and bodies: shared infrastructure, not proof of one person.
Strong identifiers are Reply-To addresses, the Message-ID domain, link domains,
call-back numbers and LINE IDs in the body (canaries' own numbers excluded), and
the From and Return-Path addresses; weak features are X-Mailer and the Date
header's time zone. Two messages are linked when they share a strong identifier
and their weak features do not conflict, and linked messages chain into one
group. That keeps an attacker who uses a different From address and link domain
per impersonated vendor in one group, through the Reply-To and Message-ID domain
it reuses. Each group lists its fingerprint and whose canaries it reached.
`--truth` reports pairwise precision (pairs grouped together that share a
sender) and recall (pairs sharing a sender that were grouped together), from the
`X-PPC-Attacker` header saved in `truth_json`. The `Received` header is ignored
because every simulated attacker sends from this machine; From can be forged,
so two attackers forging one address would merge unless their weak features
differ.

`DetectSource.py` infers which party probably leaked. A hit at a brand could
come from the brand or its platform, payment provider or logistics company. The
canary kind rules some out (a member who never ordered is unknown to payment and
logistics; a cancelled order never reached logistics), and so do fields in the
mail (an item with its order date only the brand and platform hold; an amount
with its payment method excludes logistics; a gift recipient's name excludes
payment; the buyer's name on a gift excludes logistics). Quoting an order a
party never handled rules it out. Sources are then chosen greedily, the one
explaining most remaining messages first, which prefers one shared supplier
over several brand leaks. A shared supplier must fit every hit brand: one leak
gives every brand the same list, cut off on the same day, to the same
attackers, so if an attacker group (DetectSender.py) that mailed one brand
mailed none of another's canaries, or a brand's hits stop well before the leak
date the others imply, that brand is explained separately. Sources explaining exactly the same messages are
listed as indistinguishable. The leak window is per role (the platform knew a
canary from registration, payment from payment, logistics from shipping).
Brands that use the inferred supplier but have no hit yet get a cross-brand
alert. Alerts are never proof: a brand holds all of its own data, so its own
canaries cannot rule it out, and hits at brands sharing a supplier look the same
as separate leaks at each, which the report always says. In simulation the
evidence never ruled out the true source (180 runs), a single leak was always
inferred or tied, and with several simultaneous leaks the shared-leak check cut
wrong sources from 20% to 6% (2 leaks) and from 51% to 22% (3 leaks); see
docs/EXPERIMENT.md.

`DetectLeak.py` matches each captured message's recipient to the canary table
and reports, per vendor: canaries hit, leaked fields seen in the mail (email,
name, orders), and the leak date window. The bounds differ in strength:

| Bound | Evidence | Strength |
| --- | --- | --- |
| On or after | Latest registration, or later quoted purchase, among hit canaries | Strong, if the canary table's dates are trustworthy |
| Certainly by | First phishing message received | Strong, if Mailpit's receipt times are trustworthy |
| Likely before | Next customer to register who was never mailed | Weak: attackers may just have skipped that customer |

If "on or after" is later than "certainly by", the report is marked
`INCONSISTENT` and gives no window. Possible causes: a date quoted in the mail
is not when the data was copied, the data came from another source, the
simulated data is inconsistent, or several leaks were merged.

It reads only recipients, text and receipt times, never the `X-PPC-*` headers;
leave out `--truth` for a report without scoring. There is one report per
vendor, so two leaks at the same vendor (for example from two send runs) merge;
`--truth` shows those leaks as "not scored" instead of scoring them against the
wrong event. Use a fresh email database per send run for clean scores.

Open [http://localhost:8501](http://localhost:8501) for the inbox display.
It reads the email database every five seconds and shows the ten most recently
received messages, including sender, recipients, subject, received time, and body.
There is also a manual refresh button. Email bodies are displayed as plain text;
HTML-only messages show escaped source.

For continuous capture, run this in another terminal with the virtual environment
activated:

```bash
python CatchMail.py --watch --interval 5
```

`CatchMail.py --watch` keeps capturing while more mail is sent. The dashboard
only reads SQLite; it does not fetch Mailpit itself, and it re-analyses when a
database file changes (reload the page). Press Ctrl+C to stop either
long-running process.

### Useful options

```bash
# Make three sources leak instead of two, or choose the source.
python SendMail.py --leaks 3 --seed 42
python SendMail.py --source platform-x --seed 42

# Two-wave demo: wave 1 reaches some of the leak's brands, wave 2 the rest.
python SendMail.py --source platform-x --seed 1 --plan data/plan.json --wave 1
python SendMail.py --plan data/plan.json --wave 2

# Use separate files for another demo.
python Faker.py --count 100 --db data/other_customers.db --email-list data/other_emails.txt
python SendMail.py --db data/other_customers.db
python CatchMail.py --db data/other_emails.db --base-url http://localhost:8025 --page-size 50
python -m streamlit run Dashboard.py --server.address 127.0.0.1 -- --customers-db data/other_customers.db --emails-db data/other_emails.db
```

Run a script with `--help` for its options. Default data paths are anchored to the
project directory; custom relative paths use the current working directory.
Generating another batch adds customers to the existing database and refreshes
the email list. Customers created before the vendor column existed keep an empty
vendor and never leak; delete `data/customers.db` and regenerate to start clean.
Sending again simulates new leaks and appends another run to the ground-truth log.
Capturing again skips Mailpit IDs already stored; it does not delete messages
from Mailpit. Capture reads all messages in that Mailpit instance, including any
that were there before this demo. Fetching a message's details through the Mailpit
API marks that message as read in Mailpit.

## Stored data

| File | Table or contents |
| --- | --- |
| `data/customers.db` (registry) | `brands` (ID, name, domain, platform, payment and logistics supplier IDs, `joined`), `suppliers` (ID, role, name, two-letter `id_prefix`, sending domain), `sender_domains` (allowlist: brand or supplier ID and a domain it sends legitimate mail from) |
| `data/customers.db` | `customers`: ID, name, registration date (`YYYY-MM-DD`), email, phone, brand (`vendor`, from `vendors.py`), canary `kind`, and `purchases` as a JSON list of orders: item `ID`, `bought_time`, `order_id`, `amount`, `payment_method`, `installments`, `paid_at`, `payment_txn`, `status`, `shipped_at`, `tracking_no`, `recipient_name`, `recipient_phone`, `address` |
| `--plan` file | The saved plan: ground-truth scenario, every planned message, and the waves already sent |
| `data/emails.txt` | One generated customer email address per line |
| `data/scenarios.jsonl` | Ground truth, one JSON object per send run: leaks (vendor, leak date, fields, leaked customer IDs) and campaigns (attacker, leak, targeted customer IDs) |
| `data/emails.db` | `captured_emails`: unique Mailpit ID, Message-ID, sender, recipients, subject, text/HTML bodies, received/fetched times, original API JSON, full headers except `X-PPC-*` (`headers_json`), and the `X-PPC-*` ground truth on its own (`truth_json`) |

Mailpit's message summary converts `Date` to UTC and leaves out headers such as
`X-Mailer`, so `CatchMail.py` also fetches each message's full headers. Analysis
code reads messages through `db.all_messages()` or `db.latest_messages()`, which
return the headers but never `truth_json`; only `db.ground_truth_headers()`
reads it, for scoring. Rows captured before headers were saved get them filled
in on the next capture, as long as the message is still in Mailpit.

The two databases are separate. The inbox sorts by Mailpit's received timestamp,
stored in UTC, with insertion ID as a tie breaker. An email's sender-provided Date
header does not determine its position in the inbox.

## Check and troubleshoot

```bash
python -m unittest discover -s tests -v
curl http://localhost:8025/api/v1/messages
```

- **Connection refused:** check that Mailpit is running and ports 1025/8025 are
  exposed on the host where these scripts run.
- **No customer database:** run `Faker.py` first, or pass the same `--db` path to
  the generator and sender.
- **Empty display:** run `CatchMail.py`, then confirm the display points to the
  captured email database rather than the customer database.
- **New mail is missing:** keep `CatchMail.py --watch` running, or capture again.

The implementation uses Mailpit's
[v1 HTTP API](https://mailpit.axllent.org/docs/api-v1/) and Streamlit's
[fragment refresh support](https://docs.streamlit.io/develop/api-reference/execution-flow/st.fragment).
