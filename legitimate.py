"""Recognise legitimate mail to canaries with an allowlist of brand and supplier senders.

To the brand and its suppliers a canary is an ordinary customer, so it also
gets their normal mail: newsletters, order confirmations, payment receipts and
shipping notices. Counted as phishing, that mail would raise false alarms. A
message is legitimate only if both of these hold for every canary it reached:

1. Its From domain is on the allowlist (vendors.SENDER_DOMAINS) of a party
   that is expected to know this canary: the canary's own brand, or one of the
   brand's three suppliers whose role ever sees this kind of canary
   (vendors.CANARY_KINDS). A payment provider has no reason to write to a
   member who never paid.
2. Our receiving server vouches for it: exactly one Authentication-Results
   header from our server (AUTHSERV_ID) says DKIM or SPF passed for a domain
   under the same allowlisted domain as the From address (aligned, as in
   DMARC). The From header alone can be forged by anyone.

Everything else stays in the analysis. Two cases are flagged, because each is
evidence in itself:

- spoofed: the From domain is allowlisted, but authentication did not pass.
  Someone is impersonating a brand or supplier.
- unexpected: an authenticated, allowlisted party wrote to a canary it should
  not know (another brand's supplier, or a role that never saw this kind of
  canary). Either it holds data it should not, or its mail account was taken
  over.

Limitations:
- A party whose own mail account is compromised sends phishing that passes
  every check. Allowlisted mail is left out of the analysis, but it is kept
  and listed on the dashboard.
- In production the receiving server must remove any incoming
  Authentication-Results header that carries our AUTHSERV_ID before adding its
  own (RFC 8601, section 5). Mailpit adds none, so in the simulation
  SendMail.py writes the header our server would have added.
"""

import re

from vendors import CANARY_KINDS, SENDER_DOMAINS, VENDORS, source_for

AUTHSERV_ID = "mx.canaryorder.test"  # our receiving server's name in Authentication-Results
METHOD = re.compile(r"^(dkim|spf)\s*=\s*(\w+)(.*)$", re.S)
STATUSES = ("legitimate", "spoofed", "unexpected")


def _domain(address):
    address = (address or "").strip().strip("<>").lower()
    return address.rsplit("@", 1)[1].rstrip(".") if "@" in address else address.rstrip(".")


def _under(domain, parent):
    return bool(domain) and (domain == parent or domain.endswith("." + parent))


def owners(domain):
    """{source ID: allowlisted domain} for every party whose allowlist covers this domain."""
    found = {}
    for source, domains in SENDER_DOMAINS.items():
        for allowed in domains:
            if _under(domain, allowed):
                found[source] = allowed
    return found


def verified_domains(headers):
    """Domains our receiving server says passed DKIM or SPF; None if it did not vouch.

    Only Authentication-Results headers from AUTHSERV_ID count, and only if
    there is exactly one: a second one was written by somebody else.
    """
    values = [value for name, found in (headers or {}).items()
              if name.lower() == "authentication-results" for value in found]
    ours = [value for value in values if (value.split(";", 1)[0].split() or [""])[0].lower() == AUTHSERV_ID]
    if len(ours) != 1:
        return None
    passed = set()
    for clause in ours[0].split(";")[1:]:
        match = METHOD.match(clause.strip().lower())
        if not match or match.group(2) != "pass":
            continue
        key = "header.d" if match.group(1) == "dkim" else "smtp.mailfrom"
        found = re.search(re.escape(key) + r"\s*=\s*([^\s;]+)", match.group(3))
        if found:
            passed.add(_domain(found.group(1)))
    return passed


def expected_parties(customer):
    """Brand and supplier IDs that hold this canary's data, mapped to their role."""
    brand = customer.get("vendor")
    if brand not in VENDORS:
        return {}
    roles = CANARY_KINDS.get(customer.get("kind"), {"brand", "platform"})  # every canary registered
    return {source_for(brand, role): role for role in roles}


def classify(message, customers_by_email):
    """The allowlist verdict for one message, or None if it does not concern the allowlist.

    None: the From domain is on nobody's allowlist, or the message reached no
    canary. Otherwise a dict with status (legitimate, spoofed or unexpected),
    domain (the From domain), sources (parties whose allowlist covers it),
    authenticated, expected (for each canary reached, the sources among
    them that are expected to know it) and brands (the canaries' brands).
    """
    domain = _domain(message.get("sender_email"))
    claimed = owners(domain)
    canaries = [customers_by_email[address] for address in
                ((r.get("Address") or "").lower() for r in message.get("recipients") or [])
                if address in customers_by_email]
    if not claimed or not canaries:
        return None
    verified = verified_domains(message.get("headers"))
    authentic = {source for source, allowed in claimed.items()
                 if verified and any(_under(v, allowed) for v in verified)}
    expected = {c["email"].lower(): sorted(set(expected_parties(c)) & authentic) for c in canaries}
    if not authentic:
        status = "spoofed"
    elif all(expected.values()):
        status = "legitimate"
    else:
        status = "unexpected"
    return {"status": status, "domain": domain, "sources": sorted(claimed),
            "authenticated": sorted(authentic), "expected": expected,
            "brands": sorted({c.get("vendor") or "" for c in canaries})}


def split(messages, customers):
    """(analysed, verdicts): the messages to analyse, without legitimate ones, and every verdict.

    verdicts maps Mailpit ID to classify()'s result for messages it concerns.
    Spoofed and unexpected messages stay in analysed: they are not normal mail.
    """
    by_email = {customer["email"].lower(): customer for customer in customers}
    analysed, verdicts = [], {}
    for message in messages:
        verdict = classify(message, by_email)
        if verdict:
            verdicts[message["mailpit_id"]] = verdict
        if not verdict or verdict["status"] != "legitimate":
            analysed.append(message)
    return analysed, verdicts


def counts(verdicts):
    """How many messages got each status."""
    totals = dict.fromkeys(STATUSES, 0)
    for verdict in verdicts.values():
        totals[verdict["status"]] += 1
    return totals


def score(verdicts, truth_headers):
    """Simulation only: compare verdicts with the X-PPC-Legit ground truth.

    Returns notices (simulated legitimate mail), recognised (of those, judged
    legitimate) and phishing_allowed (judged legitimate, but really phishing).
    """
    def is_notice(mailpit_id):
        headers = {k.lower(): v for k, v in truth_headers.get(mailpit_id, {}).items()}
        return bool(headers.get("x-ppc-legit"))

    notices = [mid for mid in truth_headers if is_notice(mid)]
    legitimate = {mid for mid, v in verdicts.items() if v["status"] == "legitimate"}
    return {"notices": len(notices), "recognised": sum(mid in legitimate for mid in notices),
            "phishing_allowed": sum(not is_notice(mid) for mid in legitimate)}


def print_summary(verdicts, analysed_count):
    """One line for the analysis CLIs, plus each flagged message."""
    totals = counts(verdicts)
    print(f"Allowlist: left out {totals['legitimate']} legitimate message(s) from brands and suppliers; "
          f"analysing {analysed_count}.")
    for mailpit_id, verdict in verdicts.items():
        if verdict["status"] == "spoofed":
            print(f"  ! {mailpit_id}: From {verdict['domain']} is allowlisted for "
                  f"{', '.join(verdict['sources'])} but did not pass authentication (spoofed)")
        elif verdict["status"] == "unexpected":
            print(f"  ! {mailpit_id}: {', '.join(verdict['authenticated'])} sent authenticated mail "
                  "to a canary it should not know")
