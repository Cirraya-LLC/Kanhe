# The web console

An application on the chain: a web console for a ledger, for one person on their computer or a
company on its server. `kanhe-console` serves it beside the ledger's API, as an extension of
the chain's node. It builds what it signs with the chain's client library, and the ledger applies
its own rules to it, so what someone may do on the ledger stays in their delegations; each
statement is confirmed with a passkey, checked in the browser before the tap, and what others
must approve waits for their approvals. Its Things and
Reports screens read the [search index](../index/README.md), and its rules editor runs the `bo`
compiler beside it.

`kanhe-console run` serves a web console for the ledger on this computer, at
`http://localhost:7470/console/` (or the next free port, remembered), beside the ledger's API;
`kanhe-console status`, `open`, and `stop` manage it. A company serves it on its server with
`kanhe-console run --listen 0.0.0.0:443 --tls-cert … --public-url https://ledger.example.com`
(beyond this computer only over TLS, here or by a proxy in front). It sets a ledger up for
one person or a team, signs people in, registers documents with their fields and files and what
they were made from, approves the scripts that make records, shows a thing's page, shares and
verifies proof, writes, tests, and deploys rules, creates things under them and acts on them,
connects with other organizations (consents, documents, witnessing each other, public
witnesses, relays), runs machines and AI agents, backs itself up, confirms each statement with
a passkey, collects the approvals that statements and contracts' proposals need, and sets the
organization's guardians. Not yet: Windows.

[Desktop setup](#on-the-desktop) · [Work queue](#work-queue) · [Projects](#projects) ·
[Cases](#cases) · [Storage upgrades](#upgrade-storage) · [Maintainer guide](#maintaining-the-console)

## Three operator tasks

- [Verify a proof](../../examples/trust-workflow/README.md#1-receive-a-report)
  with a recipient's local policy and original attachments. Inspect the counts
  and save the private decision report.
- [Review an amendment](../../examples/trust-workflow/README.md#2-review-a-replacement)
  on a second device. Compare the signed values, identify any unavailable
  fields and confirm the exact statement before touching a passkey.
- [Read Node and trust](../../examples/trust-workflow/README.md#3-check-the-node)
  to distinguish availability, history validation and recovery coverage. Run
  `kanhe-console backup check` locally during a maintenance window.

[Open the animated walkthrough](../../examples/trust-workflow/media/tour.gif)
or use the [offline player](../../examples/trust-workflow/tour.html) in a checkout.

## On the desktop

Open **Kanhe** in Applications on macOS or in the application menu on Linux. Both
launchers call `kanhe-console open`, which starts a stopped local console and opens
it in your browser. The macOS launcher needs the programs installed in
`/usr/local/bin`.

For a separate window, use your browser's app installation command if available
and choose to open Kanhe in a window. The shortcut opens the console home address
on the same server and port. It does not start the local service. If the service is
stopped, use the launcher or `kanhe-console open` first. The console needs a running
node. It does not cache ledger pages for offline use.

## Getting around

Home opens your work queue above the ledger totals and up to five recent records.
Open a record to check its proof in the browser. To register your first document, choose
**Register a document**. If there are no kinds yet, an owner or admin can define one
right there. Later, **Use this kind** on a kind's card opens the matching form.

The desktop console has a directory on the left. Click a folder to expand or collapse
it. With focus in the directory, Up and Down move through visible entries. Right opens
a folder or enters it, Left returns to the folder or closes it, and Enter follows a link.
The title bar lets you hide the directory without leaving the page. In a browser tab
you can also maximize the workspace. In a separate app window, use the system's
window controls. The language and sign-out controls sit at the bottom of the window.

Use **Go to…** (Ctrl+K or ⌘K) to find a page or action by name, or paste a complete
64-digit hexadecimal record ID. Typing stays local. Use the arrow keys and Enter to
open a result, or Escape to return to your work. Opening a record checks access as usual.
**Find a record** opens the search in **Things**. On an indexed ledger, the records and
contract views keep their submitted filters separately in this tab's session storage.
They survive reloads. Reset clears the current view's filters. Signing out clears both.

On a phone, open the menu for the directory, language and sign-out controls. In
**Things**, rows stack with their column labels and **Filters** reveals the extra search
fields. On long pages such as **Settings**, **Jump to section** moves between forms
without reloading the page.

### Work queue

Choose **Mine** to see your assigned project tasks, handovers, case steps and approvals.
**Team** includes requests
for the organization's consent, documents to share or collect, and automation that
needs attention. **Waiting** includes approvals you sent, requests to other parties
and open executor requests. **Urgent** cuts across those views, showing blocked
items, incoming handovers, urgent tasks, overdue work and deadlines within 24 hours. The console
compares deadlines with the server time at each check and displays them in your
local time. It shows the party or role that can move the work forward when nobody
is named. The queue itself creates no assignments or permissions.

Choose a source, type a name or ID, or use **Go to…** to reach **Work queue**.
Up and Down move the selection. Enter opens the selected item when permitted.
Check the details and evidence there before deciding. **Back to work queue** checks
the sources again and returns to the item if it is still open. The selected view
and source survive a reload in this tab. The search text and selection stay in
memory until reload or sign-out.

Expand the check time to see each source's status. **Refresh** checks all six.
If a party is unreachable, a request cannot be verified or a scan is incomplete,
an empty list cannot tell you that all work is done. **Retry** reads just that
source. It never submits an approval, grants access or answers a request. An
overdue request can still have succeeded outside the ledger. Check the external
result before attempting it again.

**Project tasks** shows up to 200 open tasks. Incoming handovers and urgent tasks
come first. Open **Projects** for the full list, including archived work.

### Projects

Use a current source build of `kanhe-console`. The 0.0.7 alpha installer predates
Projects. The web console and the desktop window share the same pages. On a phone
open the menu and choose **Projects**. Use **Go to…** to find the page by name.

**Everyone signed in to this console can read every project and discussion.**
Leave private details in the system that already controls access to them. A task,
a comment or a handover is editable planning information local to this console.
It does not sign a statement, grant access, post a payment or advance a [case](#cases).
Check a linked record or case in its own screen before acting.

#### Plan an open day

Use a separate practice folder and fictional names. Run
`kanhe-console run --ledger ./open-day`. Register the first passkey as Owen, save the
recovery code separately and use **People** to invite Clara and Kim as members and
Val as a viewer. Use a different browser profile for each person.

1. As Owen choose **Projects → New project**. Enter **July open day**, set the
   dates to 1–24 July 2027 and save. Choose **New task** once for each row.

   | Task | Assignee | July | Estimate | Depends on |
   |---|---|---|---|---|
   | Confirm venue | Clara | 1–7 | 30 min | |
   | Check guest list | Clara | 8–14 | 45 min | Confirm venue |
   | Send invitations | Kim | 16 | | Check guest list |
   | Prepare signs | Owen | 20 | | |

2. Set the guest list to high priority, mark invitations as a milestone and set
   signs to **Blocked**. On the **Board**, drag a card or press its status button.
   Confirm the change. Clara can mark the venue **Done** and then start the list.
   She opens the task and uses **Log time** to add 20 minutes. Enter only the new
   minutes each time. Logged time follows the task across handovers.
3. Try starting invitations while the list is unfinished. **Depends on** requires
   all preceding tasks to be done before a task starts or finishes. Cycles are
   refused. Reopen a completed dependency only after moving its dependents out
   of **In progress** and **Done**. Cancelled work leaves the progress count.
4. Switch between **List**, **Board**, **Calendar**, **Timeline** and **Workload**.
   Search and filters follow the selected project while signed in to the page.
   The calendar uses the due date, falling back to the start. The timeline
   plots date ranges and individual dates. Workload groups the filtered tasks
   by current assignee, with open estimates, blocked counts and total logged time.
   Use **Reset** if you cannot find a task.

#### Compare seven days across projects

Create a second project **Volunteers** with a **Review the rota** task assigned to
Clara, due 9 July with an estimate of 60 minutes. Leave the start date blank.
Open **Projects → Team schedule**, choose 8 July 2027 and enter 60 minutes per
person per day. Choose **Calculate**. The 25 minutes left on the list are spread
over seven calendar days, four minutes on each of the first four and three on
each of the last three. Clara has 64 minutes on 9 July, four above the limit.
As Owen, open **Review the rota** below the table, move its due date to 15 July
and save. Recalculate the same week. Clara now has four minutes on 9 July.
Leave **Check guest list** with Clara for the handover exercise.

The start day is the date of the estimate. The calculation shares remaining
minutes over the days from the later of that day and the task start through the
due date, including weekends and dates after the visible week. One date means
one day. The table lists earlier deadlines, missing dates and exhausted or absent
estimates separately. Check unassigned work and former accounts before treating
an empty column as spare capacity. The daily limit is a local planning assumption.
Changing it has no effect on saved dates, assignees or logged time.

#### Collaborate and hand over responsibility

1. Clara opens **Check guest list → Add comment**. She selects Kim under
   **Notify people** and asks Kim to take over. Typing a name alone does not send
   a mention. Leave a comment on the project itself for wider updates.
2. Kim opens **Projects → Notifications**, opens the task and replies.
   Returning to the Projects tab checks for new messages and offers a refresh
   that you can postpone while writing. Replies and mentions stay in the console.
   There is no email or background delivery. **Mark all as read** affects only
   your own inbox. It covers the messages on the page and leaves later arrivals
   unread.
3. Clara refreshes the task, chooses **Request handover**, selects Kim and writes
   what remains. Kim can find the request under **Home → Work queue → Project tasks**.
   Until Kim accepts, Clara remains responsible. The task cannot be closed or
   reassigned during the request.

```mermaid
flowchart LR
    A[Clara owns the task] -->|Request handover| P[Waiting for Kim]
    P -->|Kim accepts| B[Kim owns the task]
    P -->|Kim declines| A
    P -->|Sender or manager cancels| A
```

After accepting, Kim checks the assignee and **Recent activity** and finishes the
list. Invitations are now unblocked. Val can follow the work.

If the same console already has a [case](#cases) or record, open **Edit task →
Related work**. Choose an item or enter its full ID, save, then open the link
from the task and check the evidence there. Skip this step in an empty practice
ledger. Signing authority stays with the people authorized on that ledger.

| Role | Changes available |
|---|---|
| Viewer | Read the projects, schedules, discussions and activity. |
| Member | Create tasks with an initial assignee, take open unassigned tasks, post and reply. Edit or withdraw your own comments. |
| Task author or assignee | Edit the task and log time. The assignee may offer a handover. |
| Console owner or admin | Create, edit, archive or restore projects. Manage tasks, reassign work, cancel requests and withdraw comments. Only the recipient can accept or decline. |

When someone leaves, the old assignment keeps the original account key. A new
account with the same name does not inherit tasks, invitations to take over or
private notifications. A manager can cancel the old request and reassign the task.
A withdrawn comment leaves a placeholder for replies. Older backups can still
contain the original text.

#### Use the local command line

Set `KANHE_LEDGER` to the same practice folder. The following example uses
`jq` in a shell and creates a different project. These commands act as the
local operator `@cli`. They cannot read someone else's notifications or answer
a handover for them.

```sh
(
  set -eu
  export KANHE_LEDGER=./open-day
  kanhe-console project people
  created=$(kanhe-console project create --title "Print programme" --json)
  project=$(printf '%s' "$created" | jq -er '.project')
  revision=$(printf '%s' "$created" | jq -er '.revision')
  added=$(kanhe-console task create "$project" --title "Check proof" \
    --revision "$revision" --owner Clara --estimate 30 --due 2027-07-12 --json)
  task=$(printf '%s' "$added" | jq -er '.task')
  revision=$(printf '%s' "$added" | jq -er '.revision')
  kanhe-console comment add "$project" --task "$task" --revision "$revision" \
    --text "Please check the dates." --mention Kim
  kanhe-console project show "$project" --json
  kanhe-console project schedule --start 2027-07-08 --capacity 60
)
```

Use full identifiers. Get the current project revision before making a change.
Run any command with `--help` for its required arguments and `--json` for
structured results. The same registry supplies shell completion.

| Group | Operations |
|---|---|
| `project` | `list`, `show`, `people`, `schedule`, `create`, `edit`, `archive`, `restore`, `activity`, `notifications`, `read` |
| `task` | `list`, `show`, `create`, `edit`, `cancel`, `log`, `offer`, `cancel-offer` |
| `comment` | `list`, `show`, `add`, `edit`, `remove` |

#### Handle conflicts and protect the work

A concurrent change stops a stale write. Use **Review changes**, compare the
latest values with your draft and submit again only if they still make sense.
After an interrupted save, copy any unfinished text and refresh the task and
activity before submitting another comment or logging time again.

Archiving makes the project read only and removes its tasks from the active
queue and schedule. Restoring it reopens the same project. Archives still
count toward the limits. The console stores up to 128 projects, 2,048 tasks
and 4,096 comments per project in one 8 MiB workspace. Recent history is
bounded to 200 events per project and 100 notifications per account, with
a shared maximum of 2,048 notifications. Near the size limit older history
can expire sooner. A new comment that cannot fit with its notifications is
refused. Withdrawing a comment only notifies the author and the people
responsible for the work.

The console keeps `console/projects.json` beside the account roster. Its
contents stay on that console when the ledger replicates. Keep a sealed
backup with `kanhe-console backup now` and rehearse restoration into an empty
folder using a compatible build. Pre-project backups can be restored without
a workspace. Keep a backup from before upgrading if reverting to an older
binary is necessary. A plain `kanhe backup create --console` archive includes
the discussions and notifications in clear text even with `--no-vault`.

### Cases

A case is an instance of deployed rules with a public reference on its signed
creation. The [purchase walkthrough](../../examples/procure-to-pay/README.md#run-a-case-in-the-console)
provides a working template, a diagram, six forms and a local simulator.
Use a current source build for this walkthrough. The 0.0.7 alpha packages
predate the case screen.

1. In **Rules**, choose the creation link under a deployment. Enter a short
   **Case reference** safe for everyone on the ledger to read. Select documents
   by their public numbers and people by name. Use the identifier beside a
   duplicate name to tell people apart. Check the terms before signing.
2. In **Home → Work queue**, choose **Cases** and search by reference. Press
   Enter to open a row. A pending approval or request appears once in the
   combined list. Its case stays accessible in **Cases**. A reference is a
   label and can repeat. Every link and action uses the full instance ID.
3. Check the next step, responsible person, amounts, linked documents and
   **Signed history**. The action button moves keyboard focus to the current
   form or approval. For an action that takes a document, **Register a document**
   carries the case reference into a compatible form. Return after signing and
   select the new document. Registration by itself never advances the case.
4. Review the destination, latest entry and arguments at confirmation. The
   console checks the version again when preparing the call. With the browser
   verifier installed, it also checks selected people, document IDs, a
   reconciliation reference and the exact proposal against the signing bytes.
   Always review the displayed amounts and units yourself. If somebody
   acted first, refresh and review the changed state before trying again.
   Compare any returned receipt to the independent record before reconciling.
5. Completed cases leave the queue. Search the rules view in **Things** by
   exact reference to reopen one. The queue reads up to 100 open cases and
   warns when more exist or the index is behind. Direct links and the other
   sources remain usable if the index is offline.

**Evidence files.** Choose **Review proof files** to see the field names you
can disclose. All boxes start clear, including after a refresh. Check the
intended recipient and every field. Original files stay out of this export.
A revoked or replaced document, or one without a matching public `case_ref`,
can contribute public evidence only. A missing or broken link prevents a
complete export. Check the signed history before proceeding.
Save each proof separately or, where the browser offers it, use
**Save to empty folder**. All files must match one
reviewed checkpoint. If collection stops or the ledger changes, discard the
partial set and start in a fresh directory. An administrator can refresh an
older checkpoint by collecting a new set. **Share proof** still saves just
the instance history. A recipient should verify each file against an independently
obtained ledger ID and compare the checkpoint sizes and roots.

**Access.** In **People**, select the document kinds and deployments a member
needs, then choose individual actions or enter one function name per line.
Review the scope before signing. Under the selected rules, `approve` lets the
member submit a vote. The contract decides whether that vote counts. Narrower
grants do not remove earlier permissions. Review and withdraw broader grants
separately. Case links give no additional access to private fields.

**Writing a template.** Any referenced instance is searchable. A guided Bo
template can expose public fields `next_action` and `next_role`. The latter
names a person or person-list field. Empty names suspend the guided step
while an external request is open. `remaining` can show a nonnegative count.
`receipt_id` after a successful answer can prefill a `reference_id` input
for review. Use `*_record` or `*_records` for full document IDs. Explicit
links in signed arguments and current state supply the document list.
For a required `X_record`, a public `case_ref` and a kind named `*.X/1`
let the picker narrow suggestions. A shared label alone never attaches
a document. Check every condition in the rules and in the receiving
application. Display hints do not enforce authorization or matching.

The CLI uses the same data. For example, use `kanhe-index search instances
--reference AP-1 --json` for an exact lookup, then `kanhe contract instance ID
--json` to inspect an instance. The [contract commands](../../README.md#command-line)
and the [example](../../examples/procure-to-pay/README.md#verify-offline)
cover issuance, approval and independent verification.

## What it does

```sh
kanhe-console run --ledger ./ledger   # an empty directory: the browser opens the setup page
kanhe-console user add Bob --role member   # a link for Bob to register his own passkey
kanhe-console user list
kanhe-console settings show
```

- **The first run.** On a directory with no ledger, `console run` opens a one-time setup page
  (valid for an hour; also in `console/setup-link` in the ledger directory). The person gives a
  name (a nickname works; it also names the ledger), answers one question, "Will these records
  need to verify in 20 years or more?", yes by default, and creates a passkey; the console makes
  the ledger, its root and log keys (ML-DSA-65, post-quantum, for a yes; Ed25519 otherwise), and
  the person's own key, all sealed, and registers the person
  as the owner: acting in person with that passkey, under a delegation of every statement type
  but the ledger's key rotations, which requires presence. It also registers the console's
  *machine* (a device, its key sealed too) with a delegation for contract calls only: while the
  console is unlocked, the node runs it as the ledger's registrar, which holds calls proposed
  online until their consents come in, and as its keeper, which fires the time rules that come
  due. Then the recovery sheet (the
  recovery code, shown once, to print or save) and a backup folder, and Home. For scripts,
  `console setup --name NAME --credential FILE [--long-term]` does the same with a passkey from
  `presence enroll`. The console's own witness key follows the answer too. With long-term
  protection, the key store, vault and sealed backups use ML-KEM-768. The recovery code has
  52 base32 characters in 13 groups. The other choice keeps X25519 and a 26-character code.
  The owner's and machine's signatures and the passkey type stay the same.
- **A lost passkey.** "Lost your passkey?" on the sign-in page takes the recovery code and a
  new passkey: the root key makes the new passkey the owner's only one on the ledger, the lost
  one stops signing in, confirming, and unlocking, and the owner's other sessions end; while the
  organization's guardians guard it, only once they have approved it (Guardians, below). A few
  wrong codes a minute are tried at most.
- **A ledger of your own** (the quick start's, with its keys in files) opens in the console once
  its log key is sealed: `console key init`, `console key import log log.key`, then
  `console setup-link` for the owner's passkey, and `console user link` to act as a person.
- **Documents.** Kinds are the console's forms for registering records (`console kind add FILE`,
  or the Kinds screen): a record type, its fields (text, number, date, yes or no; private ones
  committed by salted hash, public ones in the metadata), and its files, optional, required, or
  none, kept with the record or not. "Register a document" uploads the files, and the page then
  checks, in WebAssembly, that the registration commits to exactly the values and files it shows
  before the passkey approves it; the record's private data and files are sealed to the ledger's
  vault key, whose private key the console holds sealed (`console key import vault FILE` for a
  ledger made from files).
- **A thing's page** shows what the ledger holds about it, and its private fields and files to
  those allowed: owners and admins, and members for the documents they registered or may
  register. **Share proof** makes the evidence file with the fields you disclose and the files'
  openings, as `kanhe export` would; **Verify** checks a proof and its files in the browser,
  with a report in the reader's language, as `kanhe verify` and the standalone page do.
  **New version** registers a document's replacement with one tap: the old one's page then says
  a newer version replaced it and links the latest, its versions are listed, Things hides old
  versions until asked, and its proof, wherever it is checked, says it was superseded.
- **Certificates.** A kind whose sheet lists `"printed": [fields]` is a certificate: the fields
  on paper. `console certificate issue TYPE --csv FILE --as KEY --out ISSUED.csv` issues a
  record per row of a table (a spreadsheet saved as CSV) and publishes each at a private
  address (`kanhe record publish`): whoever scans its QR code gets the record as it is then,
  revoked or replaced included, with the printed fields disclosed and the others sealed.
  `--out` lists what was issued, so a run that stops carries on without issuing anything twice.
  `certificate print --type TYPE --out DIR --url URL` writes a page per certificate (an A4
  template in English or Chinese, or your own HTML with `{{name}}`, `{{qr}}`, ...) to print or
  save as PDF; `certificate list`, `show`, and `withdraw` (the address down, the record kept).

  The **Certificates** screen does the same in the browser. A table of hundreds cannot be one tap
  each, so the console's machine signs them: an owner first lets it issue a kind (one tap: the
  organization grants the machine a delegation for that record type only; `certificate allow`),
  then an owner or admin checks a table and approves the batch with one passkey tap, and follows
  it as the machine issues and publishes each row (`certificate issue --machine`). The ledger shows
  those certificates as issued by the organization's device, and the activity log who started the
  batch. A certificate registered one at a time with "Register a document" is the person's own, in
  person, and is published as soon as it is registered. Each certificate shows its QR code and
  link, its page to print in the console's language, and Withdraw.

  ```sh
  kanhe-console kind add diploma.json      # ... "printed": ["name", "degree", "year"]
  kanhe-console certificate allow example.org.diploma/1
  kanhe-console certificate issue example.org.diploma/1 --csv class-of-2026.csv \
      --machine --out issued.csv --url https://ledger.example.com
  kanhe-console certificate print --type example.org.diploma/1 --out pages \
      --url https://ledger.example.com --language zh-Hant
  ```

  **In digital wallets.** A certificate can also be handed over as a W3C Verifiable Credential
  ([spec/credentials.md](../../spec/credentials.md)). An owner turns credentials on with two taps
  in "In digital wallets": the console makes a credential key of its own (ECDSA P-256, kept sealed
  with its other keys), registers it as a device, and lets it endorse records and nothing else
  (`credential allow`). Each valid certificate then has a Credential button that downloads it as
  a `.jwt`, signed by that key, which endorses the record the first time: the ledger records every
  credential issued. The console's server serves the issuer's DID document and status lists at its
  address, so a wallet checks the credential, and a Kanhe verifier the record behind it.

  ```sh
  kanhe-console credential allow
  kanhe-console certificate credential --type example.org.diploma/1 --out wallet \
      --url https://ledger.example.com
  ```
- **Scripts.** A script is a program whose output becomes records (a report a device makes, an
  executor's answers). The **Scripts** screen lists the ledger's scripts: name, version,
  whether deterministic, what runs it, its files with their sizes and digests, who approved it
  and when, and whether it was withdrawn since. An owner or an admin approves a new one, as
  `kanhe script approve` does: they choose its files or its folder, the browser computes each
  file's digest under the ledger's hash and sends only paths, sizes, and digests (never the
  files), and the page checks in WebAssembly that the bytes it approves name exactly those; the
  ledger takes a script only from a person in person, with the person verified. A script's page
  checks files someone has against the approval, in the browser (the same, changed, missing, or
  not in it; nothing is uploaded), and withdraws it with a reason and a tap (its record revoked,
  as `script revoke`): records can then no longer name it.
- **Where a record came from.** "Register a document" may name what the document was made from:
  records of this ledger, chosen from its live ones, and records of other ledgers, by that
  ledger's id and the record's, with the record's proof (that ledger's evidence of it), which the
  console checks and keeps with the new record (as `record issue --source ... --source-proof`);
  and the approved script that made it (`--script`). A record's page shows its sources, each as
  it stood when the record was made and as it stands now (live, revoked, or replaced), the other
  ledgers' organizations and standing as their kept proofs show them, with a warning when a
  source was revoked or replaced since (the record itself stays as it is), and the script with
  who approved it and whether it was withdrawn; a proof of a source on another ledger is kept
  from there too (`record source prove`). The Verify screen reports the same from a proof.
- **Claims.** "Confirm a condition" on a document's page confirms that its fields meet a
  condition without showing them ("monthly_salary is above HKD 30,000.00", not the salary): the
  console checks the conditions against the document's private data, the page checks the claim's
  bytes in WebAssembly, and a passkey tap approves it, as `kanhe claim issue` does. A condition
  that does not hold gets no claim unless asked for one that says so. The claim's page, its proof,
  and the verifier page show the condition, the answer, and whether the document was revoked or
  replaced since.
- **Rules.** The Rules screen lists the contracts on the ledger and retires them; "Write
  rules" is an editor with two views of the same rules: a form (parties, the thing and its
  fields, actions with their conditions, consents, presence, what AI agents may do, the state
  change, fields set, and requests; requirements of approvals (how many, by whom, in person,
  within, above what) and whether AI agents may approve; time rules, rules for answers, and tests;
  vocabulary packs as
  boxes to tick) and the Bo text, with its keywords in any of the three languages. The form
  writes Bo as `bo form` does, and a source opens in the form when it fits (`bo form
  --from`); otherwise it stays text, and the page says where. Each problem the compiler finds
  shows on the form field it belongs to. "Read as a contract" shows the contract's text in
  English, Traditional Chinese, and Simplified Chinese side by side; "Run the tests" runs the
  rules' tests. Deploying and retiring are approved with a passkey, and the page checks the
  code's size and SHA-256 digest in the bytes it signs. The compiler is the `bo` program beside
  `kanhe-console`, run in a child process, never in the node: one run at a time per session, at most 30 seconds, 1 GiB of
  memory, and 8 MiB of output, on at most 256 KiB of rules; only owners and admins write rules.
  Open the examples' `.bo` files (or a sheet saved with "Download") to start from them; the
  editor keeps its draft in the browser tab, so a reload does not lose it.
- **Things with rules.** "Create a thing" under deployed rules opens a form drawn from the
  contract (`bo calls`): each field and party it takes, typed, in the reader's language. A thing's
  page shows its state and fields as the contract text writes them, its parties, and its history,
  each call with who made it and whether in person; the proposals it keeps waiting for
  approvals, with who proposed and who approved them, and Approve for those who may (their own
  call of `approve`, run before the tap and confirmed in person); the actions the rules offer,
  each a form; the
  time rules that are due (the keeper fires them; "Run it now" does at once); and the requests
  waiting for an answer, which a person
  may answer by hand (done, failed, or expired, with a reason). Every call is built from what the
  person filled in (`bo args`, in the child process) and run on the ledger's state before any
  tap: a value that does not fit is shown on its field, a call the rules refuse says why in the
  reader's words, and one that needs another ledger's consent says whose, and offers to ask
  for it by file. Otherwise the page checks, in WebAssembly, that the bytes it approves are
  the call it shows. "Share proof" gives the thing's contract evidence, which `kanhe contract
  verify` and the Verify screen check.
- **Consents by file.** "Ask for consent by file" writes a proposal (`.kanhe`, as `contract
  proposal` does) with a note; the other party opens it from Home ("Open a proposal or consent
  file"), where it is verified against the thing's history and shown with the call's clauses and
  the thing's fields, consents with a tap on its own ledger, and gets the consent file to send
  back; opening that on the first console records the call, citing the consent, with a tap. The
  page checks the consent's terms and the cited consents in the bytes it approves, and a consent
  to a step the thing has left is refused. "Propose online" gives the call to the console's own
  registrar instead, which records it once the parties' consents come in through its API; the
  thing's page lists the calls it holds.
- **Parties.** The Parties screen connects two consoles with one code each way: "Make an
  invitation code" (as `peer invite`, with the console's own URL), and on the other console
  "Accept", which adds the party and shows a code to send back. Each node then asks its parties'
  registrars, every minute while unlocked and whenever Home opens, for calls waiting on its
  consent; Home lists them ("Waiting for your consent"). Reading one fetches the thing's evidence
  from its home (a home shows it to the ledgers a call it holds asks), verifies it, and shows it
  as a proposal; the consent, given with a tap, goes to the home's registrar, which records the
  call. Each console is also a witness of its parties' ledgers: its code carries its witness key,
  it follows each party's ledger from its genesis entry (`GET /v1/genesis`, pinned to the
  ledger id), and cosigns only checkpoints that extend what it cosigned before; and it asks each
  party to cosign its own latest checkpoint, keeping the cosignatures with its ledger, so its
  proofs carry them. The Parties table shows how far each side has cosigned the other, and a
  refusal (a ledger rewritten, or shown differently to different parties) as an alert.
- **Documents between parties.** "Ask for a document" on the Parties screen asks a party for one
  of its records by id (as `access request --send`): the reason, the fields wanted (or all), and
  whether its files too, approved with a tap; the request's key is kept sealed to the vault key.
  The party's Home lists what is asked of it ("Asked of you"); its page shows who asks and why,
  and the fields and kept files to share, those not asked left out. "Grant with your passkey"
  records the grant and makes the delivery (as `access grant`), which waits in its outbox for the
  asker; "Dismiss" removes a request without granting it (`access dismiss`). The asker's node
  fetches deliveries for its open requests when it asks its parties; Home lists them ("Delivered
  to you"), and opening one checks it as `access accept` does (the grant against the request,
  the record's evidence at the grant's checkpoint, exactly the fields and files granted) before
  showing the fields and offering the files. "Accept with your passkey" records the receipt and
  sends it back, and the granter sees the delivery acknowledged. A grant is withdrawn with a tap
  (its record revoked), after which its delivery is no longer handed out.
- **Questions between parties.** "Ask whether a condition holds" asks a party only whether
  conditions hold in one of its records (as `access request --if`): no key is made, since nothing
  is sealed to the asker. The party's page for the question shows the condition and whether it
  holds as the record stands; "Answer with your passkey" registers a claim that names the
  question (as `access answer`), kept for the asker; one that does not hold is answered only if
  the person ticks "Answer that it does not hold", and otherwise dismissing it looks like
  silence. The asker reads the answer verified (the claim against the question, its record, and
  its condition), never the fields, and acknowledges it with a tap; the party sees it under
  "Answered for them", where an answer is withdrawn with a tap. A kind may list fields under
  `"answers"` (a box per field in the kind form): once an owner taps "Let the console answer by
  itself" (or runs `kanhe-console answers allow`), the console's machine answers, at each
  poll, a question whose every term is about those fields, on the record's latest version, when
  it holds, valid as long as the question was asked for; a question about other fields, and
  every one that does not hold, waits for a person. Each such answer is in the activity log.
- **Settings** show the ledger and its folder, the language new browsers start in, and the
  backup folder (`console settings show|set` from the command line).
- **Archives that keep this ledger.** A trust node may keep a read-only copy of the ledger and
  the evidence of its published certificates, and answer them at its own address once the
  ledger's server is gone. In Settings, an owner or an admin lists the archives with the latest
  copy each answers, adds one by its address (the console first checks that it answers a
  checkpoint this ledger made), and removes one, while the console is unlocked; each change is
  in the activity log. The list is the ledger's `trust/archives.json`, the same that
  `kanhe trust archive` changes, at most four. Certificates' links printed after an archive is
  added name it after their own address (`&a=`), so they still verify if this ledger's server
  closes; links printed before do not. A link stays at most 800 characters, so its QR code
  stays readable (at most 109 modules a side).
- **In the background.** `kanhe-console open` starts the console if it is not running (in
  the background, its log in the console's folder) and opens it in the browser;
  `console open FILE` opens a proposal or consent file there.
  `kanhe-console service install` runs it from each login: a LaunchAgent on macOS, a systemd
  user unit elsewhere, restarted if it fails; `console service status|uninstall`. Without
  `--ledger`, the console's commands use this computer's place for a person's ledger
  (`~/Library/Application Support/Kanhe/ledger` on macOS, `$XDG_DATA_HOME/kanhe/ledger`
  elsewhere); `console status` shows it.
- **Backups.** Once a day while the console is unlocked (and on "Back up now"), it writes a
  backup into the backup folder: the ledger's backup, signed by its log key, with the console's
  folder (its sealed keys, users, kinds, settings, the witness's state, party tokens), checked by
  restoring it in memory, then sealed so that the folder (an external disk, a synced folder)
  can see the ledger id, time, storage version and size. The recovery code opens it. The folder keeps the
  newest seven and one a week for four weeks; Home shows the last backup, and warns after two
  days without one. `kanhe-console restore FILE --ledger DIR` restores the ledger and its
  console on another compatible computer. `kanhe-console backup list --folder DIR --json`
  reports each file's declared algorithm. A successful restore tests the code and the backup.
  See [Upgrade storage](#upgrade-storage) before changing a console's storage keys.

- **People.** Each user has a role (owner, admin, member, or viewer) and one or more passkeys.
  Roles gate the console, never the ledger: what someone may do on the ledger stays in their
  delegations. An invitation is a one-time code, valid for a day, kept only as a hash; it
  registers a passkey for the console's own name (never an address), made on the console's own
  page. The first owner's comes from `console setup-link`, which works only while the console
  has no owner. The **People** screen (owners and admins change it) makes an invitation link,
  shows each person's role, passkeys, and what they may do on the ledger in plain words, and
  approves someone who registered a passkey in up to three taps: their person on the ledger,
  with a key the console keeps for them; their passkeys as that person's presence; and a
  delegation of what they may do, chosen as words (register documents, of some kinds or all;
  endorse; revoke; act under rules, some or all; deploy rules; manage people, for admins), always
  in person, optionally until a date, and, if chosen, needing approvals: how many of which people
  (and machines, where approvals need not be in person, with a warning), within how many days
  (`console user approve NAME --as KEY` does the same from the command line). Each person's row
  says whose statements they approve, and whether they are a guardian; while they are, the ledger
  lets only them (or the organization) change their key or passkeys, so registering a new passkey
  for them here is refused. The page checks each
  step's bytes before its tap. Withdrawing what someone may
  do revokes their delegation with a tap; removing them ends their sessions. Settings show the
  **API tokens** for programs (made once and shown once, revoked, as `token create|list|revoke`)
  and the console's **activity log** (`console activity`): who invited, approved, changed a
  role, made a token, saved a kind, connected a party, changed a setting, or locked the console,
  and when.
- **A company's console** runs on its own host name: `console run --public-url
  https://ledger.example.com`, behind a TLS proxy or with `--tls-cert FILE --tls-key FILE`, answers
  for that name only; its setup link, invitations, and party codes carry it, and its passkeys
  are for that host name. Passkeys made for one host name do not work on another.
- **Automation** lists the requests waiting for an answer, what the console's machine (its
  keeper) fires or expires next, and the ledger's machines with what each may do. "Add an
  executor" registers a device and grants it calls on one set of rules, answering requests of the
  kinds named and nothing else; "Add an AI agent" registers an agent answering to a person, with
  what it may do in the People screen's words. Each takes two taps: the machine's registration,
  the approving person's in person, then its delegation, which only the organization can grant
  (a person's in-person delegation cannot grant presence-free work), signed with the root key the
  console holds, by an owner, after the owner's passkey, and recorded in the activity log. Then
  its key is handed out once, encrypted with a passphrase typed on the page (the console keeps no
  machine's key), with an API token and the `executor run` config and command, or the MCP client
  setup for an agent (`kanhe mcp --server URL --token-file FILE --as KEY`).
- **Action links.** Each action on a thing's page offers a link to it (`/console/#/act/THING/ACTION`)
  and its QR code, to print or show: whoever opens it signs in and sees that action's form,
  checked and approved as any other, so the link holds no secret. The page fits a phone's screen
  (one column, targets of 44 px), and passkeys on the phone itself approve.
- **Signing in** takes a passkey assertion over a fresh challenge from the console, used once
  within five minutes, with the person verified (a PIN or a biometric). A session is a bearer
  token that the node keeps only as a hash, in memory; it ends after 30 idle minutes, after 12
  hours at most, on signing out, when the console stops, or with
  `kanhe-console session revoke ID` (`console session list` shows them).
- **Sealed keys, unlocked by a passkey.** `console key init` makes the console's node key and
  prints its recovery code once. Add `--post-quantum` for ML-KEM-768 on a new key store.
  `kanhe-console key list` identifies the console storage key and the vault key separately.
  In JSON, `storage` and `vault_algorithm` can differ after importing a vault key.
  Import a signing key with
  `kanhe-console key import NAME FILE` or a matching vault key with `key import vault FILE`. The
  node key is stored only wrapped: under the recovery code, a passphrase or an unlock file
  (`console run --unlock-file`), and each owner's or admin's passkey (its PRF output). A
  console starts locked and signs nothing until a passkey's sign-in, a passphrase, or the
  recovery code unlocks it.
- **Approvals.** A delegation may need others' approvals (spec section 5.1): what its grantee
  signs is registered only once k of the people it names approve it, each in person with a
  passkey, within a window. Before the tap, the confirm screen says so ("Others must approve this
  before it is registered: 2 of Chan Tai Man, Lee Ka Yan, Ho Wing, within 7 days"), takes a note for
  them, and, for a registration, offers to show them its fields (kept on the server, readable,
  only while it waits); the tap sends it for approval instead of registering it: the node holds
  it, and **Sent for approval** (the Approvals screen) shows its progress, what became of it, and
  Withdraw. **Waiting for your approval** (a count on Home, and the Approvals screen) lists every
  statement a rule names the signed-in person for, in words: who sent it and when, each rule, who
  approved and how, what is missing, and the time left; and every contract proposal they may
  approve. A statement's page gives the browser its signed bytes: the page's WebAssembly
  recomputes its id, checks the fields shown against its field root, and refuses on any
  difference with the console's summary. **Approve with your passkey** signs the approval with the
  person's sealed key over the approval's own challenge, the passkey's tap user-verified and
  checked as the ledger checks it, the page having recomputed that challenge from the payload; the
  node registers the statement with every approval the moment its rules are met. **Decline** only
  tells whoever sent it; nothing goes on the ledger. What follows a statement held for approval
  (a person linked, a certificate published, the activity log, a recovery's new passkey, a
  machine's next step) is kept in a file in the console's folder (`follow-ups/`) and done once
  the ledger has the statement (checked at each poll and when Home or Approvals opens), so a
  restart loses none of it; it is forgotten when the statement lapses, is withdrawn, or is
  dropped. A registration's sources' proofs are kept at once, under its id. Kept in memory only,
  and so lost by a restart: a machine's key waiting to be handed out (by design never written
  down: add the machine again), and a recovered passkey's PRF output (its passkey then unlocks the
  console from its first sign-in instead). Adding a machine: if its registration waits for
  approvals and an owner confirmed it, the console grants it what was chosen by itself once it is
  registered (the organization signs it, and it goes for approval again if that needs it); a
  machine whose grant waited for approvals is set up from Automation ("Waiting to be set up")
  once the grant is registered. As `kanhe approval list|show|give|withdraw` do.
- **Guardians.** Settings show the organization's guardians in effect (who, how many, what they
  guard, since when). An owner sets them (who, k, within how many days; everything the
  organization signs, recommended, or chosen statement types), with the warnings in plain words:
  if fewer than k can ever approve again, what they guard can never be signed again; name at
  least one more guardian than k (k equal to their number only when the owner accepts it); a
  second passkey or a hardware key for each. The organization signs the setting after the
  owner's passkey, the new guardians (and, when changing them, the current ones) approve it from
  their own Approvals screen, and it takes effect when registered. Day-to-day work never waits for
  them: people and the console's machine act under their own delegations. What the organization
  signs itself waits for them once they guard everything: adding machines and AI agents, turning
  credentials on, letting the console issue a kind's certificates or answer by itself (each sent
  for approval like any other), and replacing a lost passkey with the recovery code: the recovery
  screen says, before the new passkey is made, that the guardians must approve it and which of
  them; the passkey's tap sends it for their approval (owners see it under Sent for approval), and
  once they have approved it the new passkey becomes the owner's only one and signs in, the lost
  one stops, and the owner's other sessions end. Until then nothing changes. As `kanhe ledger
  guardians set|show|remove` do.
- **Post-quantum readiness.** Owners and admins can jump directly to this section in Settings
  in the desktop and web console. It separates the whole signing history from the algorithms
  for new private files and backups, lists active signing and presence key counts, and links
  to Verify for checking a specific proof. The same inventory appears in `kanhe status --json`.
  A missing or unreadable public key is reported separately. No secret is needed.
- **Evidence for decades** (spec v0.21, section 11.1). A future quantum computer could forge
  the signatures in use today; Settings, "Keep records verifiable for decades", says in plain
  words where the ledger stands, as `kanhe status` does: whether its top (root) key and log key
  are post-quantum, whether it began so, when a witness whose key is post-quantum last cosigned,
  and which time-stamp authority's certificate expires within 90 days. For a ledger that began
  with today's keys, "Prepare for the long term" does what `kanhe ledger long-term` does, with
  the same plan (`client::plan_long_term`): the log key's rotation, then the root key's, each to
  an ML-DSA-65 key the console makes and keeps sealed where it keeps the current ones, each
  signed by the organization after an owner's passkey (one tap each), then a checkpoint with the
  new log key. The console's node holds the next log key ahead of its rotation (sealed as
  `log-next`, made when it opens a classical ledger), so it signs with it the moment the rotation
  is registered; once the ledger has rotated to a new key, that key becomes `log` or `root`, and
  the one it replaced is kept as `log-retired` or `root-retired`. While guardians guard the
  rotations, each goes for their approval, and once they have approved one, the console takes
  the next step by itself. Whatever stops it, it goes on from where it stopped: the steps are
  found again from the ledger. Home reminds owners and admins while the log key is classical
  ("prepare for the long term before 2030"), and when a time-stamp authority's certificate
  expires within 90 days. "Renew a proof file" on the Things screen takes a proof file someone
  brings back and adds this ledger's newest checkpoint that a witness cosigned or a time-stamp
  authority stamped (`client::renew_bundle`, as `kanhe evidence renew --ledger` does), verified
  with the witnesses this console asks, and says in words whether a post-quantum attestation now
  covers it; a proof file of another ledger is refused. Proofs exported now carry the newest
  checkpoint already; the Verify screen shows a proof's long-term status too.
- **Values proven without showing them** (spec v0.22, sections 6 and 11.3). A kind may mark a
  private number or date "Can be proven later without showing the value", off by default; its
  encoding comes from the field: a date, or a number with its decimal places, and its currency
  for an amount of money (`"provable": "date" | "number:SCALE" | "money:CCY:SCALE"` in the kind
  sheet, as `kanhe record issue --provable` writes it). Each such value of a document registered
  from the console, or of a certificate its machine issues from a table, is committed apart with
  a salt of its own, its opening kept in the vault; the confirmation screen says which values
  can be proven, and the page recomputes each commitment from the value shown and its opening
  before the tap. A document's page lists them, to everyone, as the ledger does. "Prove a range"
  (for those who may read its private data) proves from the vault that a value is at least, at
  most, or between bounds written as people write them (`2008-11-21`, `30000`, `HKD 30,000.00`),
  with the relying party's challenge code if it gave one: the console checks each opening
  against the registration, refuses a value outside the bounds, makes the proofs off the
  ledger's writer, verifies the whole file, and offers it with what it proves in words, as `kanhe
  evidence prove --ledger` does. "Let the holder prove..." (owners and admins: the file holds the
  values) saves the record's range openings file, all values or those chosen, each checked
  against its commitment, after a warning to give it only to the person the values belong to, as
  `kanhe record openings export` does. The Verify screen shows a proof file's provable values and
  range proofs in the reader's language, checked in the browser on the published circuit, makes
  a fresh challenge code to give whoever proves, and requires it of every range proof when given
  (`kanhe verify --range-context`); "Renew a proof file" keeps a file's range proofs and checks
  them again.
- **Confirming: one tap per statement.** `console user link NAME --actor ID --key KEY` lets a user
  act as a person of the ledger; `console user passkeys NAME --out DIR` writes their passkeys
  for `actor set-presence`. The console then prepares what the person asks for (registering,
  endorsing, or revoking a record; deploying or retiring rules; creating a thing under rules,
  acting on it, or answering its request), shows exactly what will be signed, and signs only after the
  person's passkey approves it; with a delegation that requires presence, the ledger itself
  refuses it otherwise, and the evidence shows the person was present.
- **Every request** first passes the console's checks: a Content-Security-Policy with nothing
  inline and nothing from elsewhere, and no framing, sniffing, referrers, or caching; answers
  only for the console's own names, so a page on another name that resolves to this address
  cannot reach it; and a request from another site's page is refused, while one that changes
  something must come from the console's own page.

## Upgrade storage

Use this procedure for a single console that holds its own vault key. All readers and
writers need a version that supports ML-KEM-768, including any separate client that
uploads records. A normal restore keeps the original format. Changing the ledger's
signatures in Settings also leaves the storage format alone.

1. Finish or withdraw pending approvals. Stop writes and the old console. Make a
   sealed backup to a protected folder and keep its recovery code. Check the ledger
   ID and latest checkpoint against an independent copy before switching.
2. Restore the backup into a directory that does **not** exist. The command prompts
   for the old code. Use `--recovery-code-file FILE` to read the first line of a
   protected file instead. Add `--unlock-file FILE` to set a fresh passphrase slot.

   ```sh
   kanhe-console backup now --ledger OLD_DIR --folder OLD_BACKUPS
   kanhe-console restore FILE.kanhebackup --ledger NEW_DIR --post-quantum
   kanhe status --ledger NEW_DIR --json
   kanhe audit --ledger NEW_DIR
   ```

3. **Save the new recovery code immediately.** It appears once, including in
   `--json` output. Keep that output out of logs. The command reopens the new
   slots, signing and relay keys, private records, kept attachments and pending
   request keys, and audits the restored ledger before publishing the directory.
   Existing signing keys, passkey identities and the ledger ID stay the same.
4. Make a backup of the new directory to a **different** folder. Restore it with the
   new code to a disposable directory, audit it and check representative documents.
   Never run the old and new copies as concurrent writers.

   ```sh
   kanhe-console backup now --ledger NEW_DIR --folder NEW_BACKUPS
   kanhe-console restore NEW_FILE.kanhebackup --ledger CHECK_DIR
   kanhe audit --ledger CHECK_DIR
   ```

5. Point the console at the verified directory. Unlock with the new code or unlock file.
   While unlocked, sign in again with each owner's or admin's PRF-capable passkey
   to enable automatic unlock. The old unlock slots do not carry over. Select a new
   automatic backup folder in Settings. The upgrade clears that setting to avoid
   pruning old copies.

Before any new writes, you can switch back to the original directory or restore the
original backup with its original code. After new writes, switching back would lose
those entries. Protect previous copies under your retention policy. Re-encryption
cannot change copies already taken or repair an exposed signing key. For a standalone
vault, use [vault rekey](../../README.md#the-vault).

## Maintaining the console

| Change | Start here |
|---|---|
| Desktop or browser screen | Both load [index.html](web/index.html). Follow the imports from [console.js](web/console.js) to [the queue](web/work.js), [projects](web/projects.js) or [cases](web/cases.js). Update all three [language catalogs](web/i18n/) together. |
| HTTP behavior | [Console](include/kanhe/console/console.hpp) declares the handlers. In [console.cpp](src/console.cpp), `refuse` checks Host and Origin before `route` dispatches the request. See the [request tests](../../tests/console/request_test.cpp). |
| Signed case action | Follow `prepare_route` in [approve.cpp](src/approve.cpp) to `call_body` in [instances.cpp](src/instances.cpp). After passkey confirmation, `send_signed` submits the action or sends it for further approval. |
| Local command | [commands_console.cpp](cli/commands_console.cpp) defines commands, options and help. Follow the registered handler in [cli/](cli/) to the shared operation. |
| Browser verification | [console_wasm.cpp](wasm/console_wasm.cpp) provides independent checks. Set `KANHE_CONSOLE_WASM_DIR` to the directory containing the `.mjs` and `.wasm` files from [the build script](../../tools/wasm/build.sh). |

For a console that will not start, follow [startup and process control](cli/cmd_console.cpp)
and [service installation](cli/cmd_service.cpp). For administration, see
[people and sessions](cli/cmd_people.cpp), [setup and keys](cli/cmd_keys.cpp),
[settings and document kinds](cli/cmd_settings.cpp), [backups](cli/cmd_backups.cpp)
and [long-term maintenance](cli/cmd_long_term.cpp). The running console and the
stopped-ledger commands finish registered key rotations in the same
[operation](src/setup.cpp). See the [recovery exercise](../../deploy/README.md#rehearse-recovery)
before restoring any ledger.

The web UI ships inside `kanhe-console`. The [entry point](web/console.js)
loads the current screen on demand. Keep shared frame controls in
[shell.js](web/shell.js), per-tab state and language selection in
[session.js](web/session.js), and requests in [api.js](web/api.js).
When loading a screen, check the navigation is still current before updating
the page. A retry should repeat a read without repeating a write.
[Browser checks](../../tests/browser/console_modules.js) delay and interrupt
screen loads. The [startup comparison](../../bench/README.md#compare-the-console-in-chromium)
measures sign-in, Home, the project list, a project and its first edit.
The [project controller](web/projects.js) shares state between the
[list and team schedule](web/project-schedule.js) and the
[task views](web/project-views.js). The selected view, controller, inbox
and [editor](web/project-editor.js) load in parallel when entering Projects.
This lets keyboard users close and reopen an editor in the same frame.

List every new file under `web/` in [web-files.txt](web-files.txt).
[CMake](CMakeLists.txt) checks for missing and duplicate entries and generates
the table used by [web_assets.cpp](src/web_assets.cpp). Rebuild the executable
after an edit. Both the [CLI test](../../tests/cli/console.sh) and the
[macOS package check](../../tools/package/macos/check.py) compare the
[served files](../../tools/compat/console_web.py) with the source tree.

### Trace an accepted handover

1. In the [handover exercise](#collaborate-and-hand-over-responsibility),
   [the panel](web/project-discussion.js) shows **Accept handover** to Kim.
   [The editor](web/project-editor.js) sends `accept`, the project and task IDs, and the
   revision Kim saw to `POST /console/api/projects`.
2. [The route](src/project_routes.cpp) authenticates the session and calls
   [`change_project`](include/kanhe/console/projects.hpp). [The local CLI](cli/cmd_projects.cpp)
   calls it as `@cli` and can offer a handover. Only Kim can accept this one.
3. Under the directory lock, [projects.cpp](src/projects.cpp) reloads the roster and
   rejects a stale revision with HTTP 409. `Edit::transfer` checks that Kim is the
   recipient and Clara can still offer the task. Acceptance changes the task owner
   and clears the offer. Signing authority and any [linked case](#cases) stay unchanged.
4. The console [validates](src/project_validation.cpp) the updated state before replacing
   `console/projects.json`. The [client](../../chain/client/src/backups.cpp) includes it
   in console backups. [Restore](src/backups.cpp) validates the file when present and
   accepts older backups without it.

For regression coverage, start with [roles and state changes](../../tests/console/projects_test.cpp),
[browser handovers and concurrent edits](../../tests/browser/console_projects_test.js),
and [CLI and sealed restore](../../tests/cli/projects.sh).
