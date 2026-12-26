// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// Running tests: `bo test` runs a
// contract's test blocks on its compiled code as a ledger runs calls
// (scenario.hpp). The goldens in tests/bo/golden/test/CASE/ hold each case's
// results as canonical text (results.txt) and its report in each official
// language (en.txt, zh-hant.txt, zh-hans.txt); one contract and its tests
// give the same results whatever language they are written in; and each rule
// of a step is checked: implicit consents, the party that starts an action,
// the home, signers, time, the ledger's own refusals, a failing step that
// stops its test, and the clause of the contract text a refusal comes from.
// Set KANHE_UPDATE_GOLDENS=1 to rewrite the goldens.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <kanhe/bo/build.hpp>
#include <kanhe/bo/explain.hpp>
#include <kanhe/bo/format.hpp>
#include <kanhe/bo/lexer.hpp>
#include <kanhe/bo/pack.hpp>
#include <kanhe/bo/scenario.hpp>
#include <kanhe/bo/values.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/protocol/contracts.hpp>
#include <kanhe/core/vm.hpp>
#include <kanhe/crypto/openssl.hpp>

using namespace kanhe;
using namespace kanhe::bo;

namespace {

const std::filesystem::path golden_dir = KANHE_BO_GOLDEN_DIR;
const std::filesystem::path source_dir = golden_dir.parent_path().parent_path().parent_path();

std::string read_text(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::stringstream out;
    out << in.rdbuf();
    return out.str();
}

const crypto::Provider& provider() {
    static const crypto::openssl::Provider instance;
    return instance;
}

const PackSet& official_set() {
    static const PackSet set = [] {
        PackSetRead read = make_pack_set({});
        REQUIRE(read.set.has_value());
        return std::move(*read.set);
    }();
    return set;
}

/// A source compiled, and its tests run.
struct Tested {
    Compiled compiled;
    TestResults results;
};

Tested tested(std::string_view source) {
    Tested out;
    out.compiled = compile(source, official_set());
    std::string problems;
    for (const Diagnostic& d : out.compiled.diagnostics) {
        problems += std::string(d.code) + " ";
    }
    INFO(source);
    INFO(problems);
    REQUIRE(out.compiled.build.has_value());
    REQUIRE(out.compiled.model.has_value());
    out.results = run_tests(*out.compiled.model, *out.compiled.build, provider());
    return out;
}

std::string results_of(std::string_view source) {
    const Tested t = tested(source);
    return dump(*t.compiled.model, t.results);
}

/// An answer a step gave, given again with a result of `size` bytes (more
/// than a test step's text may hold), on `code`.
struct Rerun {
    protocol::ContractInput input;
    vm::Outcome run;
};

Rerun answer_again(const Bytes& code, const StepResult& step, const std::size_t size) {
    REQUIRE(!step.calls.empty());
    Rerun out;
    out.input = step.calls.back().input;
    REQUIRE(out.input.request.has_value());
    cbor::Map arguments;
    arguments.push_back({cbor::Value::text("result"), cbor::Value::text(std::string(size, 'x'))});
    out.input.arguments = cbor::Value::map(std::move(arguments));
    const auto bytes = protocol::encode_contract_input(out.input);
    REQUIRE(bytes.has_value());
    const auto module = vm::load(code);
    REQUIRE(module.has_value());
    auto run = vm::run(*module, *bytes, provider(), crypto::HashAlg::sha256);
    REQUIRE(run.has_value());
    out.run = std::move(*run);
    return out;
}

/// True if the step's events hold `event`.
bool has_event(const StepResult& step, std::string_view event) {
    return std::ranges::find(step.events, event) != step.events.end();
}

/// The golden cases: a name and the source it runs.
std::vector<std::pair<std::string, std::filesystem::path>> cases() {
    return {
        {"agreement", golden_dir / "build/agreement-en/source.bo"},
        {"check-agreement", golden_dir / "check-agreement/source.bo"},
        {"failing", golden_dir / "test/failing/source.bo"},
        {"loan", golden_dir / "check-tests/source.bo"},
        {"supply-agreement", source_dir / "examples/supply-agreement/supply-agreement.bo"},
        // The standard library: the spec's ReceivableFinancing,
        // the native assets' flows, and an AI agent's proposal.
        {"receivable-financing", golden_dir / "test/receivable-financing/source.bo"},
        {"receivable", golden_dir / "test/receivable/source.bo"},
        {"warehouse-receipt", golden_dir / "test/warehouse-receipt/source.bo"},
        {"standard", golden_dir / "check-standard/source.bo"},
        // Time rules and the keeper: the spec's "3 days
        // overdue, suspend", every kind of time, and the IP pool.
        {"time", golden_dir / "test/time/source.bo"},
        {"membership", golden_dir / "check-time/source.bo"},
        {"ip-pool", golden_dir / "test/ip-pool/source.bo"},
        // Lists and charges: the spec's VAT on both sides of
        // its rate change, charges of every kind on one bill, and lists.
        {"tax", golden_dir / "test/tax/source.bo"},
        {"charges", golden_dir / "test/charges/source.bo"},
        {"lists", golden_dir / "test/lists/source.bo"},
        // Splitting: parts, and the demo's receivable.
        {"split", golden_dir / "test/split/source.bo"},
        {"multi-tier-split", source_dir / "examples/multi-tier-split/multi-tier-split.bo"},
        // R31: a counterparty made holder or pledgee consents, whenever its
        // role was bound.
        {"role-taking", golden_dir / "check-role-taking/source.bo"},
        // Measures: durations divided by durations, field defaults,
        // temperatures and negative literals, expectations on fields.
        {"measures", golden_dir / "test/measures/source.bo"},
        {"shipment", golden_dir / "test/shipment/source.bo"},
        {"shipment-notice", source_dir / "examples/shipment/shipment.bo"},
        // Requests: made by actions and time rules, answered done,
        // failed, and expired, refused by the ledger, and after the end.
        {"requests", golden_dir / "check-requests/source.bo"},
        // A service: subscribed, invoiced, paid, renewed, suspended,
        // resumed, and terminated; the spec's VPS, in English and in
        // Traditional Chinese.
        {"vps", golden_dir / "test/vps/source.bo"},
        {"vps-zh-hant", golden_dir / "test/vps-zh-hant/source.bo"},
        {"services", golden_dir / "check-services/source.bo"},
        // A time rule's action on the next line of its block: the states
        // it ends in are final.
        {"rule-block", golden_dir / "test/rule-block/source.bo"},
        // Approvals: the spec's payment that two directors approve, and
        // the proposer, AI agents, presence, lapse, and their refusals.
        {"payments", golden_dir / "example-approvals-en/source.bo"},
        {"approvals", golden_dir / "test/approvals/source.bo"},
    };
}

const Pack* pack(std::string_view id) {
    return official_pack(id);
}

/// The contract every rule below is tested on: a loan the customer must
/// accept in person above HKD 10,000, which a bank bound by the action
/// funds, and which the holder of the note repays.
constexpr std::string_view loan = R"(use commerce
use finance
contract Loan
parties we, customer, bank

thing Note
  amount HKD
  holder customer

can offer by we to bank with fee HKD
  requires consent of customer
  proposed -> offered
can accept by customer
  over 10_000 requires in person
  requires now < 2027-06-01
  offered -> accepted
can repay by holder
  accepted -> repaid
)";

/// The loan with these test lines.
std::string with_tests(std::string_view tests) {
    return std::string(loan) + "\n" + std::string(tests);
}

const TestResult& only(const Tested& t) {
    REQUIRE(t.results.tests.size() == 1);
    return t.results.tests.front();
}

} // namespace

TEST_CASE("bo test: a purchase can request settlement only once", "[bo][test]") {
    const auto source = read_text(source_dir / "examples/procure-to-pay/console.bo");
    const Tested t = tested(source);
    INFO(dump(*t.compiled.model, t.results));
    REQUIRE(t.results.tests.size() >= 9);
    CHECK(t.results.passed == t.results.tests.size());
    for (const auto& scenario : t.results.tests) {
        std::size_t issued = 0;
        for (const auto& step : scenario.steps) {
            if (!step.requests.empty()) {
                REQUIRE(step.requests.size() == 1);
                CHECK(step.requests.front().first == "settle_invoice");
                CHECK(step.state == "processing");
                ++issued;
            }
            if (step.state == "review") {
                CHECK_FALSE(step.final);
            }
            if (step.state == "reconciled" || step.state == "closed_as_exception") {
                CHECK(step.final);
                CHECK(issued == 1);
            }
        }
        CHECK(issued <= 1);
    }
}

TEST_CASE("bo test: the goldens", "[bo][test]") {
    const bool update = std::getenv("KANHE_UPDATE_GOLDENS") != nullptr;
    for (const auto& [name, path] : cases()) {
        INFO(name);
        const std::string source = read_text(path);
        const Tested t = tested(source);
        const std::filesystem::path dir = golden_dir / "test" / name;
        std::vector<std::pair<std::string, std::string>> texts{
            {"results.txt", dump(*t.compiled.model, t.results)},
            {"en.txt", test_report(*t.compiled.model, t.results, source, pack("en"))},
            {"zh-hant.txt", test_report(*t.compiled.model, t.results, source, pack("zh-Hant-HK"))},
            {"zh-hans.txt", test_report(*t.compiled.model, t.results, source, pack("zh-Hans-CN"))},
        };
        for (const auto& [file, text] : texts) {
            INFO(file);
            if (update) {
                std::filesystem::create_directories(dir);
                std::ofstream(dir / file, std::ios::binary) << text;
            }
            CHECK(text == read_text(dir / file));
        }
        // The same twice; every report ends with its count.
        CHECK(dump(*t.compiled.model, tested(source).results) == texts[0].second);
        const std::size_t total = t.results.tests.size();
        CHECK(texts[1].second.ends_with(
            (total == 1 ? std::string("1 test: ") : std::to_string(total) + " tests: ") +
            std::to_string(t.results.passed) + " passed, " + std::to_string(t.results.failed) +
            " failed.\n"));
        // Only the failing case fails.
        CHECK((t.results.failed > 0) == (name == "failing"));
    }
}

TEST_CASE("bo test: one contract and its tests, in any language, give the same results",
          "[bo][test]") {
    // The agreement in four spellings, its tests included.
    const std::string english = results_of(read_text(golden_dir / "build/agreement-en/source.bo"));
    CHECK(english.find("3 tests: 3 passed, 0 failed") != std::string::npos);
    for (const std::string_view spelling : {"zh-hant", "zh-hans", "mixed"}) {
        INFO(spelling);
        const std::string source =
            read_text(golden_dir / "build" / ("agreement-" + std::string(spelling)) / "source.bo");
        CHECK(results_of(source) == english);
    }
    // The spec's VPS: its contract in four spellings, with the same
    // tests.
    {
        const std::string vps = read_text(golden_dir / "test/vps/source.bo");
        const std::string tests = vps.substr(vps.find("\ntest ") + 1);
        const std::string expected = results_of(vps);
        CHECK(expected.find("5 tests: 5 passed, 0 failed") != std::string::npos);
        for (const std::string_view spelling : {"en", "zh-hant", "zh-hans", "mixed"}) {
            INFO("vps " << spelling);
            const std::string contract =
                read_text(golden_dir / ("example-vps-" + std::string(spelling)) / "source.bo");
            CHECK(results_of(contract + "\n" + tests) == expected);
        }
    }
    // Every case, formatted into each language.
    const Lexicon lexicon(official_set());
    for (const auto& [name, path] : cases()) {
        const std::string source = read_text(path);
        const std::string expected = results_of(source);
        for (const std::string_view language : {"en", "zh-Hant-HK", "zh-Hans-CN"}) {
            INFO(name << " in " << language);
            const Formatted f = format_source(source, official_set(), lexicon, pack(language));
            REQUIRE(f.source.has_value());
            CHECK(results_of(*f.source) == expected);
        }
    }
}

TEST_CASE("bo test: a proposal binds nobody, and a date moved by days stays a date", "[bo][test]") {
    const std::string source = R"(use finance
contract Grant
parties we, bank

thing G
  score number = 0
  ends date

can appoint by we to bank
  AI agent can propose
  -> appointed
can adjust by bank
  score = 10
can prolong by we
  ends = ends + 1 day

test "a proposal binds nobody"
  we create with ends = 2027-01-01
  we appoint to bank1 by AI agent -> pending approval
  bank1 adjust -> refused "bo:party bank"
  we approve in person -> appointed
  bank1 adjust -> score = 10
test "a date moved by days stays a date"
  we create with ends = 9999-12-30
  we prolong -> ends = 9999-12-31
  we prolong -> refused "bo:date"
)";
    const Tested t = tested(source);
    REQUIRE(t.results.tests.size() == 2);
    CHECK(t.results.tests[0].passed);
    CHECK(t.results.tests[1].passed);
    // Codegen 4, carried so that its deploys rebuild, did neither.
    const Compiled old = compile(source, official_set(), CompileOptions{.codegen = 4});
    REQUIRE(old.build);
    const TestResults ran = run_tests(*old.model, *old.build, provider());
    REQUIRE(ran.tests.size() == 2);
    CHECK_FALSE(ran.tests[0].passed);
    CHECK_FALSE(ran.tests[1].passed);
    CHECK(old.build->code != t.compiled.build->code);
}

TEST_CASE("bo test: a time a condition or a rule moves by days stays a date", "[bo][test]") {
    // 30 days before 0001-01-10 is in the year 0, and a day or three after
    // 9999-12-31 in the year 10000: computing them refuses the call (spec
    // section 5.5), as a calendar duration's always did.
    const std::string source = R"(contract Window
parties we

thing W
  due date

can look by we
  requires 30 days before due
  -> seen
can inspect by we
  requires overdue
  -> noticed

when overdue 3 days
  -> flagged

test "times within the years 1 to 9999"
  we create with due = 2026-01-20
  we look -> seen
  keeper flagged at 2026-01-23 -> flagged
  we inspect -> noticed
test "before the year 1"
  we create with due = 0001-01-10
  we look -> refused "bo:date"
test "after the year 9999"
  we create with due = 9999-12-31
  keeper flagged -> refused "bo:date"
  we inspect -> refused "bo:date"
)";
    const Tested t = tested(source);
    REQUIRE(t.results.tests.size() == 3);
    CHECK(t.results.tests[0].passed);
    CHECK(t.results.tests[1].passed);
    CHECK(t.results.tests[2].passed);
    // Codegen 5, carried so that its deploys rebuild, compared such times
    // as they were: the condition held, and the rule's time had not come.
    const Compiled old = compile(source, official_set(), CompileOptions{.codegen = 5});
    REQUIRE(old.build);
    const TestResults ran = run_tests(*old.model, *old.build, provider());
    REQUIRE(ran.tests.size() == 3);
    CHECK(ran.tests[0].passed);
    CHECK_FALSE(ran.tests[1].passed);
    CHECK_FALSE(ran.tests[2].passed);
    CHECK(old.build->code != t.compiled.build->code);
}

TEST_CASE("bo test: a rule for answers that would refuse changes nothing, and the answer is "
          "recorded",
          "[bo][test]") {
    // From codegen 6 on (spec bo.md 6.11): the rule sets the note, then
    // overflows; the note is put back, and the answer closes its request
    // with the reason in its event.
    const std::string source = R"(contract Notice
parties we

thing T
  tries number = 9223372036854775807
  note text = ""

can send by we
  request notify within 1 day

when notify fails
  note = reason
  tries = tries + 1

test "an overflow in the rule"
  we create
  we send
  executor notify fails with reason = "down" -> tries = 9223372036854775807, note = ""
  executor notify fails -> refused
)";
    const Tested t = tested(source);
    REQUIRE(t.results.tests.size() == 1);
    const TestResult& current = t.results.tests[0];
    CHECK(current.passed);
    REQUIRE(current.steps.size() == 4);
    CHECK(has_event(current.steps[2], "answer:notify:failed refused \"bo:overflow\""));
    CHECK(current.steps[3].happened == Happened::no_request);
    // Codegen 5, carried so that its deploys rebuild, refused the answer,
    // and its request stayed open.
    const Compiled old = compile(source, official_set(), CompileOptions{.codegen = 5});
    REQUIRE(old.build);
    const TestResults ran = run_tests(*old.model, *old.build, provider());
    REQUIRE(ran.tests.size() == 1);
    CHECK_FALSE(ran.tests[0].passed);
    REQUIRE(ran.tests[0].steps.size() >= 3);
    CHECK(ran.tests[0].steps[2].happened == Happened::refused);
    CHECK(ran.tests[0].steps[2].reason == "bo:overflow");
    CHECK(old.build->code != t.compiled.build->code);
}

TEST_CASE("bo test: a service's rules for answers that would refuse change nothing", "[bo][test]") {
    // The standard terms' rules (R34, R35). A payment received when the
    // service is suspended and paid until 9999-12-24 moves the due date to
    // 9999-12-31, and asks whether the service is still overdue: from the
    // day after, which is no date. And an invoice whose result is too long
    // for the collection's params (4,096 bytes).
    const std::string source = R"(use commerce
use services
contract Hosting
parties we, customer

service Plan
  price weekly HKD 10

can subscribe by customer
when overdue 1 day suspend

test "a payment that would ask about a day past 9999"
  we create at 9999-12-24
  customer subscribe -> active, paid until = 9999-12-24, billed until = 9999-12-31
  executor invoice done with result = "INV-1"
  keeper suspend at 9999-12-25 -> suspended
  executor collect done -> suspended, paid until = 9999-12-24
test "an invoice"
  we create at 2027-01-10
  customer subscribe -> active, paid until = 2027-01-10, billed until = 2027-01-17
  executor invoice done with result = "INV-1"
)";
    const Tested t = tested(source);
    REQUIRE(t.results.tests.size() == 2);
    CHECK(t.results.tests[0].passed);
    CHECK(t.results.tests[1].passed);
    REQUIRE(t.results.tests[0].steps.size() == 5);
    CHECK(has_event(t.results.tests[0].steps[4], "answer:collect:done refused \"bo:date\""));
    CHECK(t.results.tests[0].steps[4].requests.empty());
    // The invoice again, its result 4,100 bytes: the collection's params
    // would be too large, so the answer is recorded and changes nothing.
    REQUIRE(t.results.tests[1].steps.size() == 3);
    const Rerun again = answer_again(t.compiled.build->code, t.results.tests[1].steps[2], 4100);
    REQUIRE(again.run.ok());
    const auto output = protocol::decode_contract_output(again.run.output, again.input.home);
    REQUIRE(output.has_value());
    const auto* accept = std::get_if<protocol::ContractAccept>(&*output);
    REQUIRE(accept != nullptr);
    REQUIRE(again.input.instance.has_value());
    CHECK(std::ranges::equal(accept->state.bytes(), again.input.instance->state.bytes()));
    CHECK(accept->status == again.input.instance->status);
    CHECK(accept->requests.empty());
    REQUIRE(accept->events.size() == 1);
    CHECK(accept->events[0].name == "answer");
    const cbor::Value* refused = accept->events[0].data.find("refused");
    REQUIRE(refused != nullptr);
    REQUIRE(refused->as_text() != nullptr);
    CHECK(*refused->as_text() == "bo:request collect");
    // Codegen 5 accepted the payment, paying it until 9999-12-31 and
    // comparing the day after as it was (the service stays suspended); and
    // it refused the invoice's answer, which left its request open.
    const Compiled old = compile(source, official_set(), CompileOptions{.codegen = 5});
    REQUIRE(old.build);
    const TestResults ran = run_tests(*old.model, *old.build, provider());
    REQUIRE(ran.tests.size() == 2);
    CHECK_FALSE(ran.tests[0].passed);
    REQUIRE(ran.tests[0].steps.size() == 5);
    CHECK(ran.tests[0].steps[4].happened == Happened::accepted);
    CHECK(ran.tests[0].steps[4].state == "suspended");
    CHECK(ran.tests[1].passed);
    REQUIRE(ran.tests[1].steps.size() == 3);
    const Rerun before = answer_again(old.build->code, ran.tests[1].steps[2], 4100);
    CHECK(before.run.trap == vm::Trap::aborted);
    CHECK(std::string(before.run.abort_reason.begin(), before.run.abort_reason.end()) ==
          "bo:request collect");
}

TEST_CASE("bo test: a step expects the values of fields after its call", "[bo][test]") {
    // `-> STATE, FIELD = VALUE`, or values alone (accepted); a party
    // field by its party.
    const std::string source =
        with_tests("test \"values\"\n"
                   "  we create with amount = HKD 5_000 -> amount = HKD 5_000\n"
                   "  we offer to bank1 with fee = HKD 3 -> offered, "
                   "holder = customer, amount = HKD 5_000\n"
                   "test \"wrong\"\n"
                   "  we create with amount = HKD 5_000\n"
                   "  we offer to bank1 with fee = HKD 3 -> offered, "
                   "holder = bank1, amount = HKD 6_000\n");
    const Tested t = tested(source);
    REQUIRE(t.results.tests.size() == 2);
    CHECK(t.results.tests[0].passed);
    CHECK(t.results.tests[0].steps[1].expected_fields.size() == 2);
    CHECK(t.results.tests[0].steps[1].differing.empty());
    const StepResult& wrong = t.results.tests[1].steps[1];
    CHECK(!t.results.tests[1].passed);
    CHECK(wrong.happened == Happened::accepted);
    REQUIRE(wrong.differing.size() == 2);
    CHECK(wrong.differing[0].first == "holder");
    CHECK(wrong.differing[1].first == "amount");
    CHECK(*wrong.differing[1].second.as_int64() == 500'000);
    const std::string report = test_report(*t.compiled.model, t.results, source, pack("en"));
    // In the words of each language, fields in the contract's order.
    CHECK(report.find("Expected: the call is accepted, and the instance is offered; then amount is "
                      "HKD 6,000.00 and holder is bank1.") != std::string::npos);
    CHECK(report.find("but amount is HKD 5,000.00 and holder is the customer.") !=
          std::string::npos);
}

TEST_CASE("bo test: consents are given by every party asked, but those a step withholds",
          "[bo][test]") {
    // The bank, bound by the offer to a ledger only the test names, and the
    // customer consent; without an expectation, a step expects an accept.
    const Tested t = tested(with_tests("test \"offered\"\n"
                                       "  we create with amount = HKD 5_000\n"
                                       "  we offer to bank1 with fee = HKD 3\n"));
    const TestResult& r = only(t);
    CHECK(r.passed);
    const StepResult& offer = r.steps[1];
    CHECK(offer.happened == Happened::accepted);
    CHECK(offer.state == "offered");
    REQUIRE(offer.consents.size() == 2);
    CHECK(ledger_label(t.results, offer.consents[0], nullptr) != "");
    // The first run asks; the second carries the consents, in ascending
    // order of ledger, none the home's.
    REQUIRE(offer.calls.size() == 2);
    CHECK(offer.calls[0].input.consents.empty());
    REQUIRE(offer.calls[1].input.consents.size() == 2);
    CHECK(std::ranges::lexicographical_compare(offer.calls[1].input.consents[0].first.bytes(),
                                               offer.calls[1].input.consents[1].first.bytes()));
    for (const auto& [id, signer] : offer.calls[1].input.consents) {
        CHECK(id != r.home);
        CHECK(signer.kind == 0);
    }
    // The bank is bound to bank1's ledger by the offer's argument.
    const protocol::Id bank1 = test_ledger_id("bank1", provider());
    CHECK(offer.calls[1].input.arguments.find("bank")->as_bytes() != nullptr);
    CHECK(*offer.calls[1].input.arguments.find("bank")->as_bytes() ==
          Bytes(bank1.bytes().begin(), bank1.bytes().end()));
    CHECK(ledger_label(t.results, bank1, nullptr) == "bank1");
    CHECK(ledger_label(t.results, test_ledger_id("role.customer", provider()), nullptr) ==
          "the customer");
    CHECK(ledger_label(t.results, test_ledger_id("role.customer", provider()),
                       pack("zh-Hant-HK")) == "客戶");
    // The home is we's ledger.
    CHECK(r.home == test_ledger_id("role.we", provider()));

    // Withheld: the call waits for exactly those parties.
    const Tested waits =
        tested(with_tests("test \"waits\"\n"
                          "  we create with amount = HKD 5_000\n"
                          "  we offer to bank1 with fee = HKD 3 -> consent of bank1\n"
                          "  we offer to bank1 with fee = HKD 3 -> consent of (customer, bank1)\n"
                          "  we offer to bank1 with fee = HKD 3 -> consent of customer\n"));
    CHECK(only(waits).passed);
    CHECK(only(waits).steps[1].happened == Happened::waits);
    CHECK(only(waits).steps[2].waits.size() == 2);
    // A consent the call does not need is no wait: the step fails.
    const Tested not_asked =
        tested(with_tests("test \"not asked\"\n"
                          "  we create with amount = HKD 5_000\n"
                          "  we offer to bank1 with fee = HKD 3\n"
                          "  customer accept in person -> consent of bank1\n"));
    CHECK(!only(not_asked).passed);
    CHECK(only(not_asked).steps[2].happened == Happened::accepted);
}

TEST_CASE("bo test: a step whose party does not start the action waits for the one that does",
          "[bo][test]") {
    const Tested t =
        tested(with_tests("test \"starters\"\n"
                          "  we create with amount = HKD 5_000\n"
                          "  customer offer to bank1 with fee = HKD 3 -> consent of we\n"
                          "  we offer to bank1 with fee = HKD 3 -> offered\n"
                          "  we accept -> consent of customer\n"
                          "  customer accept -> accepted\n"
                          "  bank1 repay -> consent of customer\n"
                          "  customer repay -> repaid\n"));
    const TestResult& r = only(t);
    CHECK(r.passed);
    // The home starts the offer: the customer's step waits for the home's
    // call, worded so.
    CHECK(r.steps[1].happened == Happened::waits);
    CHECK(r.steps[1].waits == std::vector<protocol::Id>{r.home});
    CHECK(outcome_text(r.steps[1], t.results, nullptr) == "the call waits for us to make it");
    CHECK(outcome_text(r.steps[1], t.results, pack("zh-Hant-HK")) == "調用正等待我方提交");
    // The holder (a field) starts repay: the bank's step waits for it.
    CHECK(r.steps[5].waits ==
          std::vector<protocol::Id>{test_ledger_id("role.customer", provider())});
}

TEST_CASE("bo test: signers, presence, and AI agents", "[bo][test]") {
    // Over HKD 10,000 the customer must prove presence: an AI agent, or the
    // organization's own signature, is refused; a person in person is not.
    const Tested t = tested(with_tests("test \"presence\"\n"
                                       "  we create with amount = HKD 50_000\n"
                                       "  we offer to bank1 with fee = HKD 3\n"
                                       "  customer accept -> refused \"bo:in-person accept\"\n"
                                       "  customer accept by AI agent -> refused\n"
                                       "  customer accept in person -> accepted\n"));
    const TestResult& r = only(t);
    CHECK(r.passed);
    const auto starter_signer = [&](const StepResult& s) {
        REQUIRE(!s.calls.empty());
        REQUIRE(!s.calls.back().input.consents.empty());
        return s.calls.back().input.consents.front().second;
    };
    CHECK(starter_signer(r.steps[2]).kind == 0);
    CHECK(starter_signer(r.steps[3]).kind == 2);
    CHECK(starter_signer(r.steps[3]).model.has_value());
    CHECK(starter_signer(r.steps[4]).kind == 1);
    CHECK(starter_signer(r.steps[4]).presence == protocol::PresenceMethod::webauthn);
    // The home's own call carries the step's signer.
    const Tested home = tested(with_tests("test \"home\"\n"
                                          "  we create in person with amount = HKD 5\n"
                                          "  we offer to bank1 by AI agent with fee = HKD 3\n"));
    CHECK(only(home).steps[0].calls[0].input.caller_signer.kind == 1);
    CHECK(only(home).steps[1].calls[0].input.caller_signer.kind == 2);
}

TEST_CASE("bo test: approvals, by people only tests name, the same in every language",
          "[bo][test]") {
    // The spec's payment in four spellings: the same results.
    const std::string english =
        results_of(read_text(golden_dir / "example-approvals-en/source.bo"));
    CHECK(english.find("3 tests: 3 passed, 0 failed") != std::string::npos);
    for (const std::string_view spelling : {"zh-hant", "zh-hans", "mixed"}) {
        INFO(spelling);
        CHECK(results_of(read_text(golden_dir / ("example-approvals-" + std::string(spelling)) /
                                   "source.bo")) == english);
    }
    const Tested t = tested(read_text(golden_dir / "example-approvals-en/source.bo"));
    REQUIRE(t.results.tests.size() == 3);
    const TestResult& two = t.results.tests[0];
    CHECK(two.passed);
    // A person a step names calls as itself: its actor id derives from its
    // name, and it signs as a person, with presence in person.
    const auto person = [&](std::string_view name) -> protocol::Id {
        const std::string seed = "kanhe-bo-test person " + std::string(name);
        const auto digest = provider().digest(crypto::HashAlg::sha256, as_bytes(seed));
        REQUIRE(digest.has_value());
        return *digest;
    };
    REQUIRE(two.steps.size() == 7);
    CHECK(two.steps[1].calls.front().input.caller == person("dave"));
    CHECK(two.steps[1].calls.front().input.caller_signer.kind == 1);
    CHECK(two.steps[1].calls.front().input.caller_signer.presence ==
          protocol::PresenceMethod::webauthn);
    CHECK(two.steps[5].calls.front().input.caller == person("bob"));
    CHECK(!two.steps[5].calls.front().input.caller_signer.presence.has_value());
    // The proposal is kept; alice's approval is recorded; bob's completes it.
    CHECK(has_event(two.steps[1], "propose:disburse"));
    CHECK(!has_event(two.steps[1], "approval:disburse"));
    CHECK(two.steps[1].proposed == "disburse");
    CHECK(has_event(two.steps[2], "approval:disburse"));
    CHECK(two.steps[2].approved == "disburse");
    CHECK(two.steps[3].reason == "bo:approved disburse");
    CHECK(two.steps[4].reason == "bo:approver disburse");
    CHECK(two.steps[5].reason == "bo:in-person disburse");
    CHECK(has_event(two.steps[6], "approval:disburse"));
    CHECK(has_event(two.steps[6], "approve:disburse"));
    CHECK(two.steps[6].approved.empty());
    CHECK(two.steps[6].state == "disbursed");
    // The directors are the people the creation names, as actor ids.
    const cbor::Value state = two.steps[1].calls.front().input.instance->state.value();
    const cbor::Value* directors = state.find("fields")->find("directors");
    REQUIRE(directors != nullptr);
    REQUIRE(directors->as_array() != nullptr);
    REQUIRE(directors->as_array()->size() == 3);
    const protocol::Id alice = person("alice");
    REQUIRE((*directors->as_array())[0].as_bytes() != nullptr);
    CHECK(std::ranges::equal(*(*directors->as_array())[0].as_bytes(), alice.bytes()));
    // The proposal: [function, arguments, time, proposer, approvals].
    const auto pending = [](const StepResult& s) {
        REQUIRE(!s.calls.empty());
        REQUIRE(s.calls.back().output.has_value());
        const auto& accept = std::get<protocol::ContractAccept>(*s.calls.back().output);
        const cbor::Value held = accept.state.value();
        const cbor::Value* list = held.find("pending");
        REQUIRE(list != nullptr);
        REQUIRE(list->as_array() != nullptr);
        return *list->as_array();
    };
    {
        const cbor::Array kept = pending(two.steps[2]);
        REQUIRE(kept.size() == 1);
        const cbor::Array& entry = *kept[0].as_array();
        REQUIRE(entry.size() == 5);
        CHECK(*entry[0].as_text() == "disburse");
        CHECK(entry[1].is_null());
        CHECK(entry[2].as_int64() == two.steps[1].time);
        REQUIRE(entry[3].as_array() != nullptr);
        const protocol::Id dave = person("dave");
        REQUIRE((*entry[3].as_array())[0].as_bytes() != nullptr);
        CHECK(std::ranges::equal(*(*entry[3].as_array())[0].as_bytes(), dave.bytes()));
        REQUIRE(entry[4].as_array() != nullptr);
        CHECK(entry[4].as_array()->size() == 1);
    }
    CHECK(pending(two.steps[6]).empty());
    // Nobody for a small payment; too late for a week-old proposal.
    CHECK(t.results.tests[1].passed);
    CHECK(t.results.tests[2].passed);
    CHECK(t.results.tests[2].steps[2].reason == "bo:lapsed disburse");
    // The report says an approval is recorded, in the reader's language.
    CHECK(outcome_text(two.steps[2], t.results, pack("en")) ==
          "an approval of disburse is recorded; the proposal waits for more approvals");
    // The refusals name the contract text's line of approvals.
    const model::Test& test = t.compiled.model->tests.front();
    for (const Pack* language : {pack("en"), pack("zh-Hant-HK"), pack("zh-Hans-CN")}) {
        const Explained text = explain(*t.compiled.model, language);
        for (const std::size_t step : {3U, 4U, 5U}) {
            const ExplainedClause* line =
                refusal_clause(text, *t.compiled.model, test.steps[step], two.steps[step]);
            REQUIRE(line != nullptr);
            CHECK(line->kind == "approvals");
            CHECK(line->requirement == 1);
        }
    }
}

TEST_CASE("bo test: approvals, the proposer, AI agents, lapse, and the limits", "[bo][test]") {
    const Tested t = tested(read_text(golden_dir / "test/approvals/source.bo"));
    REQUIRE(t.results.tests.size() == 8);
    for (const TestResult& r : t.results.tests) {
        CHECK(r.passed);
    }
    // The one who proposes, alone enough: the call runs, keeping nothing.
    const StepResult& alone = t.results.tests[0].steps[1];
    CHECK(alone.state == "signed");
    CHECK(alone.proposed.empty());
    CHECK(!has_event(alone, "propose:sign"));
    // An AI agent counts where the action lets it and no presence is asked.
    const TestResult& agents = t.results.tests[2];
    CHECK(has_event(agents.steps[2], "approval:ship"));
    CHECK(agents.steps[4].reason == "bo:approver ship");
    CHECK(agents.steps[5].calls.front().input.caller_signer.kind == 2);
    CHECK(agents.steps[5].state == "shipped");
    CHECK(agents.steps[7].reason == "bo:approver audit");
    CHECK(agents.steps[8].reason == "bo:in-person audit");
    // An AI agent's proposal completes only with a person in person: an
    // approval that would complete it without one is refused.
    const TestResult& proposal = t.results.tests[3];
    CHECK(proposal.steps[4].reason == "bo:approve reimburse");
    CHECK(has_event(proposal.steps[5], "approval:reimburse"));
    CHECK(has_event(proposal.steps[5], "approve:reimburse"));
    CHECK(proposal.steps[5].state == "reimbursed");
    // A requires line after the line of approvals is requirement 2.
    CHECK(t.results.tests[4].steps[2].reason == "bo:requires ship 2");
    // Another party starts it: refused before its consent is asked.
    CHECK(t.results.tests[5].steps[1].reason == "bo:approvals return_order");
    // The new proposal drops the lapsed one first.
    const TestResult& lapse = t.results.tests[6];
    CHECK(!has_event(lapse.steps[1], "lapse:note_it"));
    CHECK(has_event(lapse.steps[2], "lapse:note_it"));
    CHECK(has_event(lapse.steps[2], "propose:note_it"));
    CHECK(has_event(lapse.steps[3], "approve:note_it"));
    // Sixteen proposals at most.
    const TestResult& full = t.results.tests[7];
    REQUIRE(full.steps.size() == 18);
    CHECK(full.steps[16].proposed == "note_it");
    CHECK(full.steps[17].reason == "bo:pending");
}

TEST_CASE("bo test: time, from 2026-01-01 or the first at, never going back", "[bo][test]") {
    const Tested none = tested(with_tests("test \"no date\"\n"
                                          "  we create with amount = HKD 5\n"));
    CHECK(only(none).steps[0].time == test_start_ms());
    CHECK(test_start_ms() == days_from_civil(2026, 1, 1) * 86'400'000 - default_offset_ms);
    // A test starts on 2026-01-01 (its first date is later); each step keeps
    // the time before it.
    const Tested t = tested(with_tests("test \"late\"\n"
                                       "  we create with amount = HKD 5\n"
                                       "  we offer to bank1 with fee = HKD 3 at 2027-05-01\n"
                                       "  customer accept\n"
                                       "  customer repay at 2027-07-01\n"));
    const TestResult& r = only(t);
    CHECK(r.passed);
    const std::int64_t may = days_from_civil(2027, 5, 1) * 86'400'000 - default_offset_ms;
    CHECK(r.steps[0].time == test_start_ms());
    CHECK(r.steps[1].time == may);
    CHECK(r.steps[2].time == may);
    CHECK(r.steps[2].calls.back().input.time == static_cast<protocol::Timestamp>(may));
    CHECK(r.steps[3].time == days_from_civil(2027, 7, 1) * 86'400'000 - default_offset_ms);
    // A test whose first date is earlier starts then.
    const Tested early = tested(with_tests("test \"early\"\n"
                                           "  we create with amount = HKD 5\n"
                                           "  we offer to bank1 with fee = HKD 3 at 2025-03-01\n"));
    CHECK(only(early).steps[0].time ==
          days_from_civil(2025, 3, 1) * 86'400'000 - default_offset_ms);
    // The contract reads it: too late to accept.
    const Tested late = tested(with_tests("test \"too late\"\n"
                                          "  we create with amount = HKD 5\n"
                                          "  we offer to bank1 with fee = HKD 3\n"
                                          "  customer accept at 2027-06-01 -> refused "
                                          "\"bo:requires accept 2\"\n"));
    CHECK(only(late).passed);
}

TEST_CASE("bo test: time rules, the keeper, a UTC offset, and month ends", "[bo][test]") {
    // Due on 31 January at UTC-05:00: a month later is the end of February,
    // and days are counted at -05:00.
    constexpr std::string_view source = R"(use commerce
contract Rent
parties we, customer

thing Lease
  due date
  fee HKD
  UTC offset "-05:00"

can pause by we
  active -> paused
when due + 1 month and active
  fee = fee + HKD 10
when paused 2 days
  -> ended

test "two days paused"
  we create with due = 2027-01-31, fee = HKD 100 at 2027-01-01
  we pause at 2027-02-28
  keeper ended at 2027-03-01 -> refused "bo:when when.ended"
  keeper ended at 2027-03-02 -> ended
)";
    const Tested t = tested(source);
    REQUIRE(t.compiled.model->utc_offset_ms == -5 * 3'600'000);
    CHECK(t.compiled.model->offset_rule.empty());
    const TestResult& r = only(t);
    CHECK(r.passed);
    constexpr std::int64_t day = 86'400'000;
    constexpr std::int64_t offset = -5 * 3'600'000;
    // Local midnights at -05:00.
    CHECK(r.steps[1].time == days_from_civil(2027, 2, 28) * day - offset);
    // The rule that only sets a field has a function, which no step can name
    // (a step names the action a rule does, or its state change's target).
    CHECK(t.compiled.build->interface.contains("when.rule"));
    CHECK(t.compiled.build->interface.contains("when.ended"));
    // The keeper's call: the rule's function, no arguments, a device.
    const TestCall& kept = r.steps[3].calls.back();
    CHECK(kept.input.function == "when.ended");
    CHECK(kept.input.arguments.is_null());
    CHECK(kept.input.caller_signer.kind == 3);
    CHECK(kept.input.caller == r.steps[0].calls[0].input.caller);
    // The state keeps the time each rule last applied for, and when the
    // instance last changed state; the event says when the rule applied.
    const auto* accept = std::get_if<protocol::ContractAccept>(&*kept.output);
    REQUIRE(accept != nullptr);
    const std::int64_t at = days_from_civil(2027, 3, 2) * day - offset;
    const cbor::Value state = accept->state.value();
    CHECK(*state.find("since")->as_int64() == at);
    CHECK(*state.find("fired")->find("when.ended")->as_int64() == at);
    CHECK(state.find("fired")->find("when.rule")->is_null());
    REQUIRE(accept->events.size() == 2);
    CHECK(accept->events[0].name == "when");
    CHECK(*accept->events[0].data.find("time")->as_int64() == at);
    CHECK(*accept->events[0].data.find("late")->as_int64() == 0);
    CHECK(accept->events[1].name == "ended");
    // The fee rule's time: 28 February at -05:00, not the 31st of a month
    // that has none.
    const Tested fee = tested(std::string(source.substr(0, source.find("test \""))) +
                              "test\n"
                              "  we create with due = 2027-01-31, fee = HKD 100\n");
    const model::Model& m = *fee.compiled.model;
    const Build& b = *fee.compiled.build;
    // Run the rule by hand: on 27 February it is not due; on the 28th it is.
    const auto run_at = [&](std::int64_t time) {
        protocol::ContractInput in = only(fee).steps[0].calls[0].input;
        const auto created =
            std::get<protocol::ContractAccept>(*only(fee).steps[0].calls[0].output);
        in.function = "when.rule";
        in.arguments = cbor::Value::null();
        in.instance = protocol::ContractInstanceView{only(fee).steps[0].calls[0].input.contract,
                                                     1,
                                                     created.state,
                                                     created.status,
                                                     *created.parties,
                                                     {},
                                                     0};
        in.time = static_cast<protocol::Timestamp>(time);
        const auto bytes = protocol::encode_contract_input(in);
        REQUIRE(bytes.has_value());
        const auto module = vm::load(b.code);
        REQUIRE(module.has_value());
        auto outcome = vm::run(*module, *bytes, provider(), crypto::HashAlg::sha256);
        REQUIRE(outcome.has_value());
        return std::string(outcome->abort_reason.begin(), outcome->abort_reason.end());
    };
    CHECK(m.rules.size() == 2);
    CHECK(run_at(days_from_civil(2027, 2, 28) * day - offset - 1) == "bo:when when.rule");
    CHECK(run_at(days_from_civil(2027, 2, 28) * day - offset).empty());
}

TEST_CASE("bo test: the ledger's own refusals, and a test that stops at its first failure",
          "[bo][test]") {
    const Tested t = tested(with_tests("test \"final\"\n"
                                       "  we create with amount = HKD 5\n"
                                       "  we offer to bank1 with fee = HKD 3\n"
                                       "  customer accept\n"
                                       "  customer repay -> repaid\n"
                                       "  customer repay -> refused\n"
                                       "  customer repay -> refused \"bo:state repay\"\n"
                                       "  customer repay\n"));
    const TestResult& r = only(t);
    CHECK(!r.passed);
    CHECK(r.steps[3].final);
    CHECK(r.steps[4].happened == Happened::final_instance);
    CHECK(r.steps[4].calls.empty());
    CHECK(r.steps[4].status == StepStatus::passed);
    // A reason the ledger's refusal does not give.
    CHECK(r.steps[5].status == StepStatus::failed);
    CHECK(r.steps[6].status == StepStatus::skipped);
    CHECK(r.steps[6].calls.empty());
    CHECK(t.results.failed == 1);
    // A creation that waits for the home leaves no instance.
    const Tested none = tested(with_tests("test \"no instance\"\n"
                                          "  we create with amount = HKD 5 -> consent of we\n"
                                          "  we offer to bank1 with fee = HKD 3 -> refused\n"));
    CHECK(only(none).passed);
    CHECK(only(none).steps[1].happened == Happened::no_instance);
    CHECK(outcome_text(only(none).steps[1], none.results, nullptr) ==
          "refused by the ledger: there is no instance, since its creation was not accepted");
}

TEST_CASE("bo test: a refusal names the clause of the contract text it comes from", "[bo][test]") {
    const Tested t = tested(with_tests("test \"clauses\"\n"
                                       "  we create with amount = HKD 50_000\n"
                                       "  customer accept -> refused\n"
                                       "  we offer to bank1 with fee = HKD 3\n"
                                       "  customer accept -> refused\n"
                                       "  customer accept in person at 2027-07-01 -> refused\n"));
    const TestResult& r = only(t);
    CHECK(r.passed);
    const model::Test& test = t.compiled.model->tests.front();
    for (const Pack* language : {pack("en"), pack("zh-Hant-HK"), pack("zh-Hans-CN")}) {
        const Explained text = explain(*t.compiled.model, language);
        const ExplainedClause* state =
            refusal_clause(text, *t.compiled.model, test.steps[1], r.steps[1]);
        REQUIRE(state != nullptr);
        CHECK(state->kind == "transition");
        CHECK(state->function == "accept");
        const ExplainedClause* presence =
            refusal_clause(text, *t.compiled.model, test.steps[3], r.steps[3]);
        REQUIRE(presence != nullptr);
        CHECK(presence->requirement == 1);
        const ExplainedClause* time =
            refusal_clause(text, *t.compiled.model, test.steps[4], r.steps[4]);
        REQUIRE(time != nullptr);
        CHECK(time->requirement == 2);
        CHECK(refusal_clause(text, *t.compiled.model, test.steps[2], r.steps[2]) == nullptr);
    }
    CHECK(r.steps[1].reason == "bo:state accept");
    CHECK(r.steps[3].reason == "bo:in-person accept");
    CHECK(r.steps[4].reason == "bo:requires accept 2");
    CHECK(outcome_text(r.steps[4], t.results, pack("zh-Hans-CN")) ==
          "调用被拒绝，因为 accept 的第 2 项要求未满足（bo:requires accept 2）");
}

TEST_CASE("bo test: parts, by the party that holds them", "[bo][test]") {
    // A receivable split twice: each part is an instance of
    // its own, with its parent's id and its depth in the view, and a step
    // acts on the part its party holds or the party it names holds.
    constexpr std::string_view contract = R"(use finance
contract Split
parties issuer, supplier

asset Receivable
  amount HKD
  tier number
  holder supplier

can split
can pledge
can pay

)";
    const std::string source =
        std::string(contract) +
        "test \"parts\"\n"
        "  issuer issue with amount = HKD 10, tier = 1\n"
        "  supplier split with parts = (HKD 6, HKD 4), recipients = (a1, a2)\n"
        "  a1 split with parts = (HKD 5, HKD 1), recipients = (b1, a1)\n"
        "  b1 pledge to bank1 -> pledged\n"
        "  issuer pay a2 -> paid\n"
        "  issuer pay b1 -> paid\n";
    const Tested t = tested(source);
    const TestResult& r = only(t);
    CHECK(r.passed);
    CHECK(r.steps[1].part.empty());
    CHECK(r.steps[1].parts == 2);
    CHECK(r.steps[1].final);
    CHECK(r.steps[2].part == "1");
    CHECK(r.steps[2].parts == 2);
    CHECK(r.steps[3].part == "1.1");
    CHECK(r.steps[4].part == "2");
    CHECK(r.steps[5].part == "1.1");
    // The part's view: its parent (the root's first part) and its depth.
    const protocol::ContractInput& in = r.steps[3].calls.front().input;
    REQUIRE(in.instance.has_value());
    CHECK(in.instance->depth == 2);
    REQUIRE(in.instance->parent.has_value());
    const protocol::ContractInput& parent = r.steps[2].calls.front().input;
    REQUIRE(parent.instance.has_value());
    CHECK(*in.instance->parent == parent.instance->id);
    CHECK(parent.instance->depth == 1);
    const auto id =
        protocol::child_instance_id(provider(), crypto::HashAlg::sha256, parent.instance->id, 0);
    REQUIRE(id.has_value());
    CHECK(in.instance->id == *id);
    // The parts' states: the amount, the holder, one tier down.
    const cbor::Value state = in.instance->state.value();
    const cbor::Value* fields = state.find("fields");
    REQUIRE(fields != nullptr);
    CHECK(fields->find("amount")->as_int64() == 500);
    CHECK(fields->find("tier")->as_int64() == 3);
    CHECK(in.instance->parties.at("holder") == test_ledger_id("b1", provider()));
    CHECK(dump(*t.compiled.model, t.results).find("part=1.1") != std::string::npos);
    CHECK(test_report(*t.compiled.model, t.results, source, pack("en")).find("On part 1.1.") !=
          std::string::npos);

    // No single part: a party that holds none (or several), or a holder
    // named that holds none.
    const Tested none =
        tested(std::string(contract) +
               "test \"no part\"\n"
               "  issuer issue with amount = HKD 10, tier = 1\n"
               "  supplier split with parts = (HKD 6, HKD 4), recipients = (a1, a2)\n"
               "  issuer pay -> paid\n"
               "test \"no holder\"\n"
               "  issuer issue with amount = HKD 10, tier = 1\n"
               "  supplier split with parts = (HKD 6, HKD 4), recipients = (a1, a1)\n"
               "  issuer pay a1 -> paid\n");
    REQUIRE(none.results.tests.size() == 2);
    const StepResult& anyone = none.results.tests[0].steps[2];
    CHECK(anyone.happened == Happened::no_part);
    CHECK(anyone.status == StepStatus::failed);
    CHECK(outcome_text(anyone, none.results, nullptr).starts_with("no single instance to act on"));
    const StepResult& two = none.results.tests[1].steps[2];
    CHECK(two.happened == Happened::no_part);
    REQUIRE(two.holder.has_value());
    CHECK(outcome_text(two, none.results, nullptr) ==
          "no single instance to act on: a1 holds none of this test's instances, or more than one");
}

TEST_CASE("bo test: the report", "[bo][test]") {
    const Tested t = tested(with_tests("test \"one\"\n"
                                       "  we create with amount = HKD 5\n"
                                       "  we offer to bank1 with fee = HKD 3 -> offered\n"
                                       "test\n"
                                       "  we create with amount = HKD 5\n"
                                       "  we offer to bank1 with fee = HKD 3\n"
                                       "  -> accepted\n"
                                       "  customer accept\n"));
    const std::string report =
        test_report(*t.compiled.model, t.results,
                    with_tests("test \"one\"\n"
                               "  we create with amount = HKD 5\n"
                               "  we offer to bank1 with fee = HKD 3 -> offered\n"
                               "test\n"
                               "  we create with amount = HKD 5\n"
                               "  we offer to bank1 with fee = HKD 3\n"
                               "  -> accepted\n"
                               "  customer accept\n"),
                    nullptr);
    CHECK(report.starts_with("Test \"one\": passed\n"));
    CHECK(report.find("Test number 2: FAILED at step 2\n") != std::string::npos);
    // A step and its expectation on two lines are shown as one.
    CHECK(report.find("  Step 2 (line 25) FAILED: we offer to bank1 with fee = HKD 3 -> "
                      "accepted\n") != std::string::npos);
    CHECK(report.find("    Expected: the call is accepted, and the instance is accepted.\n") !=
          std::string::npos);
    CHECK(report.find("  Step 3 (line 27) not run: customer accept\n") != std::string::npos);
    CHECK(report.ends_with("2 tests: 1 passed, 1 failed.\n"));
    // No tests at all.
    const Tested none = tested(loan);
    CHECK(test_report(*none.compiled.model, none.results, loan, nullptr)
              .starts_with("This file has no tests"));
    CHECK(none.results.tests.empty());
}
