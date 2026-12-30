# InboxCNX seal roots

InboxCNX seals every mail it stores within an hour of fetching it. This
repository holds one seal root per day, so that anyone can check later that a
mail and its timestamps are unchanged, without trusting InboxCNX.

Every 30 minutes InboxCNX puts the mail stored since the last run into a
Merkle tree and chains the tree's root to the previous root. Each root is
time-stamped by Sectigo's EU-qualified time stamp authority and by FreeTSA.
Every root is public at `https://api.inboxcnx.com/seal/roots`. Once a day the
latest root is appended to `roots.txt` here. Through the chain, one root fixes
every root before it.

The history of this repository is outside InboxCNX's control. Force pushes and
branch deletion are blocked, and the `append-only` workflow turns any push red
that does more than append one line.

## `roots.txt`

One line per day:

```
<index> <created at, ISO 8601 UTC> <root, 64 hex>
```

`created at` is the 30-minute slot of the run, not the instant the root was
computed. Mail fetched shortly after it can be under this root.

## What is sealed

The leaf of one mail or of one log entry is a text: a JSON object, hashed byte for
byte as UTF-8. It is never rebuilt from its members, so a later kind of leaf needs
no new verifier. `type` says what the text is, and `nonce` holds 32 random bytes,
so a sibling hash in a proof reveals nothing about another leaf. Times are ISO 8601
in UTC with six decimals, ids are strings.

The members of a `message`:

| Member | Content |
|---|---|
| `messageId`, `applicationId`, `mailboxId` | the mail, the application and the mailbox it belongs to |
| `contentHash` | SHA-256 of the raw mail as InboxCNX fetched it |
| `receivedAt`, `detectedAt`, `fetchedAt`, `processedAt` | when the mail provider received the mail, and when InboxCNX learned of it, fetched and processed it. `null` when unknown |
| `lock` | the lock against deletion the mail had when it was sealed: `mode` (`governance` or `compliance`) and its end `retainUntil`, `null` for no end. `null` without a lock |

Every change of a lock or a legal hold after that is an entry in a log, and each
entry is sealed too. The members of a `log`:

| Member | Content |
|---|---|
| `eventId`, `createdAt` | the entry and its time |
| `event` | what happened, see below |
| `applicationId`, `mailboxId`, `messageId` | what it concerns. `null` for no single mailbox or mail |
| `old`, `new` | the state before and after: the lock (`mode`, `retainUntil`) and the legal hold (`hold`) |
| `actor` | who did it. `type` is `api_key`, `user` (a dashboard user) or `system` (InboxCNX itself), `id` the key or user and `null` for `system`. `externalId` is what the application stated about the person in its own system. InboxCNX does not check it |
| `reason` | why, only where there is a reason |

| Event | Meaning |
|---|---|
| `lock` | the lock of a mail was set, changed or removed |
| `legal_hold`, `mailbox_legal_hold` | the legal hold of a mail, or of a whole mailbox, was set or released |
| `deletion` | a locked mail was deleted, since its mailbox was revoked (`reason` is `mailbox_revoked`) or its application terminated (`application_terminated`). `old` is the lock it had. The entry remains as the proof of the deletion |
| `locks_end` | the application was terminated, and all locks of its mail end at `new.retainUntil`, 90 days later. What is locked then is deleted by InboxCNX itself, with a `deletion` each |

More events and members may follow. A reader who does not know one still verifies
the text.

The trees follow RFC 6962 with SHA-256: a leaf hashes as `SHA-256(0x00 ‖ leaf)`,
a node as `SHA-256(0x01 ‖ left ‖ right)`. One tree per mailbox and run, a second
one for the log entries of a mailbox, and one tree over the roots of these trees. Each
root has a random place in it, and random leaves fill it up to a fixed size: neither
says how many mailboxes the run held. The chain:

```
root_n = SHA-256(root_(n-1) ‖ treeRoot_n)        root_(-1) = 32 zero bytes
```

## Verifying a mail

You need the raw mail, its proof, `python3` (3.8 or later) and `openssl` (3 or later).
Nothing else.

1. Fetch the proof and the raw mail with an API key that may read the mail:

   ```sh
   curl -H "Authorization: Bearer $KEY" https://api.inboxcnx.com/v1/messages/$ID/seal > proof.json
   curl -H "Authorization: Bearer $KEY" https://api.inboxcnx.com/v1/raw/$ID > raw.eml
   ```

2. Fetch the chain up to now and check the proof:

   ```sh
   curl https://api.inboxcnx.com/seal/roots?limit=500 > roots.json
   python3 verify.py proof.json raw.eml --chain roots.json --tokens tokens
   ```

   `GET /seal/roots` answers up to 500 roots. While `nextCursor` is not `null`,
   fetch the next page with `cursor=<nextCursor>` and put the pages into one JSON
   list: `[page1, page2]`. To start at the root of the proof, pass `afterIndex` with
   its index minus one, and leave it out for index 0.

   `verify.py` hashes the raw mail and compares it with `contentHash`, hashes the
   leaf, follows both audit paths to the root, checks every link of the chain and
   writes one `<authority>.der` per time stamp to `tokens/`. It prints the sealed text, its root and the
   latest root of the chain. Read the text: it says whose mail this is.

3. Check that the latest root, or a later one it leads to, is in `roots.txt`,
   and look at the commit date of that line.

4. Check the time stamps of the mail's root:

   ```sh
   openssl ts -verify -digest <root> -token_in -in tokens/sectigo.der -CAfile sectigo-root.pem
   openssl ts -verify -digest <root> -token_in -in tokens/freetsa.der -CAfile freetsa-root.pem
   ```

   The roots of trust: "Sectigo Qualified Time Stamping Root R45" from
   `http://crt.sectigo.com/SectigoQualifiedTimeStampingRootR45.crt` (DER;
   convert with `openssl x509 -inform DER -in … -out sectigo-root.pem`), and
   FreeTSA's `https://freetsa.org/files/cacert.pem`. A `token` is `null` while
   the authority has not answered yet; a later run fills it in.

   A certificate expires after some years. Then add `-attime` with the time of the
   stamp in seconds since the Unix epoch, which checks the certificates as of then:

   ```sh
   openssl ts -reply -token_in -in tokens/sectigo.der -text | grep 'Time stamp:'
   openssl ts -verify -digest <root> -token_in -in tokens/sectigo.der -CAfile sectigo-root.pem -attime <seconds>
   ```

   This relies on the key of the TSA not having fallen into other hands since.

### An entry of the lock log

An entry needs no raw mail. List the entries of a mail, then check one like a
mail, steps 2 to 4 above without `raw.eml`:

```sh
curl -H "Authorization: Bearer $KEY" "https://api.inboxcnx.com/v1/lock-events?messageId=$ID"
curl -H "Authorization: Bearer $KEY" https://api.inboxcnx.com/v1/lock-events/$EVENT/seal > event.json
python3 verify.py event.json --chain roots.json --tokens tokens
```

`verify.py` takes no raw mail for a text without `contentHash`.

### What it shows

The time stamp shows when the root existed. Because the text is in the tree
under that root, it shows that the text existed in this form at that time, and
with it the mail of that hash. It says nothing about the time before: the gap
between the mail's `fetchedAt` and the stamp's time is the span in which the mail was
stored but not yet sealed. The stamp's time shows with `openssl ts -reply -token_in -in tokens/sectigo.der -text`.

### What to keep

The proof of a mail ends with the mail, also when InboxCNX keeps its id but no longer
stores the mail. To prove it later without InboxCNX, keep the raw mail, its proof with
all its time stamps in it, `roots.json`, a copy of this repository, and the CA
certificates of the time stamp authorities. For a lock or a deletion also keep the
proofs of its log entries. A current `verify.py` also reads proofs saved in the older
form with `tokens`.
