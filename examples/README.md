# Examples

Kanhe itself knows nothing about cameras, agreements, or receivables. A record is a
document of a type you name; a contract, written in [Bo](../spec/bo.md), says what may
happen to a thing and who must agree; and anyone can verify what happened, offline. These
examples show what that looks like for particular uses. They are examples, not features:
copy one, change its words and its rules, or write your own.

Two exercises use the chain directly.

- [Receiving evidence and running a node](trust-workflow/README.md) includes a
  local policy, an agent's proposed replacement, independent approval and a
  recovery drill. Watch the [animation](trust-workflow/media/tour.gif) or open
  [the interactive tour](trust-workflow/tour.html) from a checkout.
- [Verifying a build](verify-build/README.md) checks two signed build reports
  against an independently obtained verifier page and source revision.

Each contract example is a directory with

- its contract in Bo, with the tests the contract carries (`bo test` runs them);
- a script that runs the whole story on one computer, narrated step by step, each party
  with a ledger of its own;
- a short README: what it shows, and how to run it.

| Example | What it shows | Ledgers |
|---|---|---|
| [day-student](day-student/) | A student's application signed by four offices in turn while the form keeps changing: each form version is a deploy, the old one retired, so no one starts on an old form and what was started is finished on its own; each office takes only its own step (a delegation); the filled-in form is a private record, and security sees only the name and class | 1 school |
| [lending](lending/) | A camera lent between two people: rules of a dozen lines, the borrower's consent on his own ledger, a private record for the details, and the history verified offline. No server, no platform | 2 people |
| [supply-agreement](supply-agreement/) | An agreement proposed by one organization and signed once two others consent: a person at one, an AI agent (through MCP) at the other; a registrar collects the consents online; one ledger uses the Chinese SM2 and SM3 algorithms | 3 organizations |
| [receivable-financing](receivable-financing/) | A receivable pledged to a bank, a second pledge on that instance refused, then released, sold to a factoring company and paid. The bank lends only once a regulator has witnessed the pledge. | 5 organizations |
| [procure-to-pay](procure-to-pay/) | Match order, receipt and invoice lines, hold a changed account for independent review, require two of three directors and reconcile a simulated payment after losing the first reply. | 1 buyer |
| [supply-chain-privacy](supply-chain-privacy/) | Who sees what along a supply chain: a tier-1 supplier's order to its own supplier on its own ledger, its fields disclosed one by one, so the tier-2 supplier never learns who the tier-1 supplier's customer is; a bank shown everything, which pays the tier-2 supplier early against the core enterprise's receivable, pledged to it; the core enterprise sees the pledge, not the tier-2 supplier | 4 organizations |
| [multi-tier-split](multi-tier-split/) | Multi-tier supply-chain finance: a receivable split down a supply chain, each part an instance of its own, a part pledged to a bank that verifies the whole chain offline first | 6 organizations |
| [shipment](shipment/) | A chain of custody: goods kept cold, handed from a shipper to a carrier, a transit warehouse, and a consignee. The driver signs each handover in person with a hardware key, a data logger (a device) posts readings, readings in tenths of a degree (°C), a keeper marks the shipment late, delivery charges each whole day late and asks for a notice that an executor sends (a request, answered on the ledger), the consignee checks a QR code and claims from an insurer; one ledger uses SM2 and SM3 | 5 organizations |
| [events](events/) | A concert ticket in the words of a vocabulary pack of the organizer's own (`events.vocab`: reserve, check in, guest, in three languages, with standard terms): the pack checked, the contract deployed with it, the fan's consent, and the history verified offline by someone without the pack file, since the deploy carries it | 2 (an organizer, a fan) |
| [idc-hosting](idc-hosting/) | A server rented and billed each month, on the `services` and `commerce` packs: the provider's ledger on a three-member cluster whose keeper suspends the server when overdue; an executor whose two webhooks (a fake control panel, a fake billing system that collects only once the whole amount is in) provision, invoice, collect, suspend, resume, terminate, and reclaim the address; an AI agent answers notices through MCP, a clerk a cash payment by hand; a month passes by `KANHE_CLOCK_OFFSET`, not by waiting | 2 (a provider on 3 servers, a customer) |

## Running one

Every script needs `kanhe` and the `bo` compiler beside it (GCC 16 builds `bo`: the `gcc-*`
presets, the release packages, and the Docker image have both):

```sh
cmake --preset gcc-release && cmake --build --preset gcc-release --target kanhe bo kanhe-console kanhe-index
examples/lending/lending.sh build/gcc-release/bin/kanhe                  # in a temporary directory
examples/lending/lending.sh build/gcc-release/bin/kanhe ./lending-demo   # keep the ledgers
```

The scripts are also tests: `ctest -R demo_` runs every one (`demo_day_student`, `demo_lending`,
`demo_supply_agreement`, `demo_receivable_financing`, `demo_supply_chain_privacy`, `demo_multi_tier_split`,
`demo_events`, `demo_shipment`, `demo_idc_hosting`, `demo_procure_to_pay`). Shipment and
procurement use SoftHSM to stand in for hardware keys (`brew install softhsm`, or
`apt install softhsm2`). The procurement demo uses Python 3 and its standard library.

## Industry words

Bo's core holds generic words only; words of particular fields live in official vocabulary
packs, which a contract declares at its top (`bo vocab list` shows them). The finance
examples use the `finance` pack (`use finance`: pledge, pay, split, with the standard terms of
each), and the supply agreement its role words for a supplier and a bank and, from the
`commerce` pack, its price (`use commerce`, `use finance`). The hosting example's server is a
`service` of the `services` pack, billed each period with the `commerce` pack's `collect`. The lending and shipment contracts
use core words only. An example's own words (its parties, fields, states, and actions) are
always its own.

Words you use in many contracts can go into a vocabulary pack of your own, a file like the
official ones: your concepts, their spellings in each language, and the standard terms of
your actions in Bo. The `events` example has one; `bo vocab check FILE` checks a
pack, and `--vocab FILE` on every `bo` command reads it. A
deploy embeds the whole pack in the contract's source bundle, so whoever verifies the
contract rebuilds it without the file.
