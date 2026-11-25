# PPC email simulation setup

> 中文說明：每個檔案做什麼、目前完成的流程，請看 [PROJECT_STATUS.md](PROJECT_STATUS.md)；
> 下一版設計請看 [DESIGN.md](DESIGN.md)。

This implements the pipeline in `Setup.md`, using `midterm_proposal.pdf` and
`final.md` as background:

```text
Faker.py → data/customers.db + data/emails.txt
                  ↓
             SendMail.py → Mailpit SMTP :1025
                                 ↓ HTTP API :8025
                            CatchMail.py → data/emails.db → Display.py
```

The current scope is synthetic customer generation with one fictional vendor per
canary address, a simulation of vendor leaks bought by several attackers, email
capture, a display of the latest ten messages, leak attribution (which vendor
leaked and roughly when), sender grouping (which messages came from the same
attacker), and content comparison (which messages use the same script). Alerts
in the display are future work.

## Simulation model

- **Vendors** (`vendors.py`): five fictional shops. Each customer is registered at
  exactly one of them, so a phishing email to that address points at that vendor.
- **Leaks** (`SendMail.py`): each run picks `--leaks` vendors. A leak happens on a
  leak date and contains only customers registered by then. An `orders` leak
  also contains their purchases up to that date; a `basic` leak has names and
  emails only.
- **Attackers** (`SendMail.py`): three profiles with their own From, Reply-To,
  Message-ID domain, X-Mailer, link domain, Date time zone and favourite
  templates. Each leak is bought by one or two attackers, who mail part of the
  leaked records. Templates overlap between attackers, so the template alone
  does not identify the sender. Templates that quote an order are used only when
  the leaked record has one.
- **Ground truth**: `X-PPC-Template`, `X-PPC-Attacker` and `X-PPC-Leak` headers,
  plus one JSON line per run in `data/scenarios.jsonl`. Analysis must not read
  these; use them only to score the analysis.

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
running, reuse it. Otherwise, the command from `final.md` starts a local instance:

```bash
docker run -d --name mailpit \
  -p 127.0.0.1:8025:8025 \
  -p 127.0.0.1:1025:1025 \
  axllent/mailpit
```

Use Mailpit's default capture behavior without SMTP forwarding or a relay.
The sender connects only to the local machine. Generated recipients use real
provider domains but are synthetic addresses; the simulation does not create
accounts or check whether those addresses exist. Message links use the reserved
`.test` domain and the messages are marked as simulations.

## Run

Generate customers, simulate leaks and send the attackers' mail, and capture
the messages:

```bash
python Faker.py --count 100 --seed 42
python SendMail.py --seed 42 --dry-run   # optional: print the plan only
python SendMail.py --seed 42
python CatchMail.py
python DetectLeak.py --truth   # which vendor leaked, scored against the ground truth
python DetectSender.py --truth # which messages share a sender, scored likewise
python DetectSimilar.py --truth # which messages share content, scored likewise
python -m streamlit run Display.py --server.address 127.0.0.1
```

`DetectSimilar.py` compares subjects and bodies. It first replaces details
that change per recipient with placeholders (`<NAME>`, `<VENDOR>`, `<URL>`,
`<TIME>`, `<DATE>`, `<ID>`) and drops the simulation's `[演練]` tag and footer.
It then splits each text into overlapping 3-character pieces, since Chinese
has no spaces between words, and scores each pair by the Jaccard index: shared
pieces over all distinct pieces, from 0 to 1. Pairs at or above `--threshold`
(default 0.6) chain into content clusters. The report lists each cluster's
senders (the `S` groups from `DetectSender.py`), a sender-by-cluster table, and
which content several senders share. `--like MAILPIT_ID` lists the messages most
like one message, and `--truth` scores clusters against `X-PPC-Template`. With
the simulated templates, copies of one script score 1.00 from the same sender
and about 0.87 from another (only the signature differs); different scripts
score at most about 0.35. Comparing every pair grows with the square of the
message count: 64 messages take a fraction of a second, which is fine at this
project's scale of hundreds of messages.

`DetectSender.py` groups messages by sender from their headers and links.
Strong identifiers are Reply-To addresses, the Message-ID domain, link domains,
and the From and Return-Path addresses; weak features are X-Mailer and the Date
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

Keep the capture process running while sending more mail. The display refresh
only reads SQLite; it does not fetch Mailpit itself. Press Ctrl+C to stop either
long-running process.

### Useful options

```bash
# Make three vendors leak instead of two.
python SendMail.py --leaks 3 --seed 42

# Use separate files for another demo.
python Faker.py --count 20 --db data/demo_customers.db --email-list data/demo_emails.txt
python SendMail.py --db data/demo_customers.db
python CatchMail.py --db data/demo_inbox.db --base-url http://localhost:8025 --page-size 50
python -m streamlit run Display.py --server.address 127.0.0.1 -- --db data/demo_inbox.db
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
| `data/customers.db` | `customers`: ID, name, registration date (`YYYY-MM-DD`), email, purchases as a JSON list of `{ "ID": ..., "bought_time": ... }`, and vendor ID from `vendors.py` |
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
