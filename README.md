# PPC email simulation setup

This implements the pipeline in `Setup.md`, using `midterm_proposal.pdf` and
`final.md` as background:

```text
Faker.py → data/customers.db + data/emails.txt
                  ↓
             SendMail.py → Mailpit SMTP :1025
                                 ↓ HTTP API :8025
                            CatchMail.py → data/emails.db → Display.py
```

The current scope is synthetic customer generation, three simulated phishing
formats, email capture, and a display of the latest ten messages. Leak detection,
vendor attribution, and cross-brand alerts from the proposal are future work.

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

Generate customers, send one randomly selected template per customer, and capture
the messages:

```bash
python Faker.py --count 100 --seed 42
python SendMail.py --seed 42
python CatchMail.py
python -m streamlit run Display.py --server.address 127.0.0.1
```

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
# Send a small sample from the customer database.
python SendMail.py --limit 10 --seed 42

# Use separate files for another demo.
python Faker.py --count 20 --db data/demo_customers.db --email-list data/demo_emails.txt
python SendMail.py --db data/demo_customers.db
python CatchMail.py --db data/demo_inbox.db --base-url http://localhost:8025 --page-size 50
python -m streamlit run Display.py --server.address 127.0.0.1 -- --db data/demo_inbox.db
```

Run a script with `--help` for its options. Default data paths are anchored to the
project directory; custom relative paths use the current working directory.
Generating another batch adds customers to the existing database and refreshes
the email list. Sending again creates another message for each selected customer.
Capturing again skips Mailpit IDs already stored; it does not delete messages
from Mailpit. Capture reads all messages in that Mailpit instance, including any
that were there before this demo. Fetching a message's details through the Mailpit
API marks that message as read in Mailpit.

## Stored data

| File | Table or contents |
| --- | --- |
| `data/customers.db` | `customers`: ID, name, registration date (`YYYY-MM-DD`), email, and purchases as a JSON list of `{ "ID": ..., "bought_time": ... }` |
| `data/emails.txt` | One generated customer email address per line |
| `data/emails.db` | `captured_emails`: unique Mailpit ID, Message-ID, sender, recipients, subject, text/HTML bodies, received/fetched times, and original API JSON |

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
