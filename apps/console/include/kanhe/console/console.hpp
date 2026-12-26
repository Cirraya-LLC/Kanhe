// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <variant>
#include <vector>

#include <nlohmann/json.hpp>

#include <kanhe/client/records.hpp>
#include <kanhe/client/relay_client.hpp>
#include <kanhe/console/backups.hpp>
#include <kanhe/console/certificates.hpp>
#include <kanhe/console/keystore.hpp>
#include <kanhe/console/sessions.hpp>
#include <kanhe/console/users.hpp>
#include <kanhe/core/bytes.hpp>
#include <kanhe/core/cbor.hpp>
#include <kanhe/core/error.hpp>
#include <kanhe/core/protocol/approvals.hpp>
#include <kanhe/core/protocol/exchange.hpp>
#include <kanhe/core/protocol/statement.hpp>
#include <kanhe/crypto/openssl.hpp>
#include <kanhe/ledger/ledger.hpp>
#include <kanhe/node/http.hpp>
#include <kanhe/node/long_term.hpp>
#include <kanhe/node/peers.hpp>
#include <kanhe/node/trust.hpp>

/// The web console's server side: the page's files, compiled into the
/// binary; the headers every answer carries; and the checks every request
/// passes before anything else (its Host and its Origin). The node serves it
/// beside its API, through `node::ApiOptions::console`.
namespace kanhe::search {
class Index;
}

namespace kanhe::console {

namespace http = node::http;

/// The Content-Security-Policy of every console answer: the page's own
/// scripts, styles, and WebAssembly, nothing inline, nothing from elsewhere,
/// and no string ever turned into HTML or script (Trusted Types, with no
/// policy: the page builds its DOM from text only).
inline constexpr std::string_view content_security_policy =
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; "
    "img-src 'self' blob: data:; connect-src 'self'; manifest-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

/// The Content-Security-Policy of a certificate's page to print, in place of
/// the console's (a browser applies every policy an answer carries, and the
/// console's would block the page's own style): sandboxed, its inline style,
/// and nothing loaded from anywhere.
inline constexpr std::string_view certificate_page_policy =
    "sandbox; default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'none'";

/// An origin the console answers for: "http://localhost:7470",
/// "https://ledger.example.com". Lower case, no path, no default port.
/// Threads started for one piece of work each (a delivery sealed, a
/// message to a party), off the ledger's writer and the server's threads:
/// `wait` waits for every one, those they start included, so that none
/// outlives what it uses (the ledger's API, the console, the server it
/// answers). Thread-safe.
class Tasks {
public:
    Tasks() = default;
    Tasks(const Tasks&) = delete;
    Tasks& operator=(const Tasks&) = delete;
    ~Tasks() { wait(); }

    void run(std::function<void()> work);
    void wait();

private:
    struct Task {
        std::shared_ptr<std::atomic<bool>> done;
        std::jthread thread;
    };
    std::mutex mutex_;
    std::list<Task> running_;
};

struct Origin {
    std::string scheme;
    std::string host;
    /// 0 for the scheme's default port.
    unsigned port = 0;

    /// "scheme://host[:port]", as browsers send it in an Origin header.
    [[nodiscard]] std::string text() const;
    /// "host[:port]", as a Host header names it.
    [[nodiscard]] std::string authority() const;
};

/// Parses a public URL ("https://ledger.example.com", with no path but "/")
/// into its origin. Errc::invalid_argument otherwise.
[[nodiscard]] Result<Origin> parse_origin(std::string_view url);

/// The origins of a console on this computer's loopback addresses at `port`:
/// localhost, 127.0.0.1, and [::1], over http.
[[nodiscard]] std::vector<Origin> loopback_origins(unsigned port);

/// What the console's routes use; each must outlive the console.
struct Services {
    /// The console's folder in the ledger directory (state_directory).
    std::filesystem::path directory;
    const crypto::Provider* provider = nullptr;
    ledger::Clock* clock = nullptr;
    ledger::Entropy* entropy = nullptr;
    Sessions* sessions = nullptr;
    /// The console's sealed keys; without it, nothing is ever unlocked.
    KeyStore* keys = nullptr;
    /// The `bo` program, which the rules routes run as `bo ...` in a child
    /// process; empty for a console that runs no compiler.
    std::string compiler{};
};

/// The compiler in a child process: at most this long, this much memory,
/// and this much output; sources and sheets at most this large.
inline constexpr std::chrono::seconds compiler_time{30};
inline constexpr std::uint64_t compiler_memory_mib = 1024;
inline constexpr std::size_t compiler_output = 8 * 1024 * 1024;
inline constexpr std::size_t max_rules_input = 256 * 1024;
inline constexpr std::size_t max_compiler_runs = 2;

/// A passkey ceremony begun and not yet finished: registering one with an
/// invitation, or signing in. Its challenge is used once.
struct Ceremony {
    bool enroll = false;
    Bytes challenge;
    std::string rp_id;
    std::string origin;
    /// For registering: the invitation's hash and the name to register.
    std::string invitation;
    std::string name;
    protocol::Timestamp expires = 0;
    /// Registering an owner's new passkey after the recovery code opened the
    /// console: only the recovery route finishes it.
    bool recovery = false;
};

/// A statement prepared for a person's approval: built and held by the
/// console, approved once, within two minutes, by that person's passkey tap.
/// A file uploaded for a registration: kept in the console's folder, for
/// its user only, until the registration is approved or it expires.
struct Upload {
    std::string user;
    std::string name;
    std::string media_type;
    std::uint64_t size = 0;
    std::filesystem::path path;
    protocol::Timestamp expires = 0;
};

inline constexpr protocol::Timestamp upload_lifetime = 30 * 60'000;
inline constexpr std::size_t max_uploads = 64;

/// A record's registration being prepared: the private data and the files
/// the console seals once the statement is signed (they name its id).
struct Draft {
    client::Vault vault;
    /// The uploads it attaches, in the registration's order.
    std::vector<std::string> uploads;
    bool keep_files = false;
    /// For an access request: the key made for it, kept sealed to the vault
    /// key under the request's id once it is signed.
    std::shared_ptr<const crypto::openssl::HpkeKey> request_key;
    /// For an access receipt: the delivery it acknowledges, kept under its
    /// grant's id once it is signed.
    std::optional<std::pair<protocol::Id, Bytes>> delivery;
    /// The approved script its provenance names (v0.18), if any.
    std::optional<protocol::Id> script;
    /// The proofs of its sources on other ledgers, checked, kept with the
    /// record once it is registered; and the uploads they came from.
    std::vector<std::pair<protocol::Source, Bytes>> source_proofs;
    std::vector<std::string> proof_uploads;
};

/// The terms an access request's, grant's, or receipt's metadata holds, as
/// the page shows them and its checks compare them; null for other types.
[[nodiscard]] nlohmann::json access_terms(std::string_view type, const cbor::Value& metadata);

/// The terms a script's approval holds (a `kanhe.script/1` record's
/// metadata: its name, version, files, whether deterministic, its runtime),
/// as the page shows them and its checks compare them; null if they do not
/// read as a script's.
[[nodiscard]] nlohmann::json script_terms(const cbor::Value& metadata);

struct Prepared {
    std::string user;
    protocol::Statement statement;
    /// The signer's key id, which the presence challenge names.
    protocol::Id kid;
    /// The console's sealed key that signs it.
    std::string key;
    Bytes challenge;
    std::string rp_id;
    std::string origin;
    protocol::Timestamp expires = 0;
    /// For a registration.
    std::optional<Draft> draft;
    /// For a call citing consents: their bundles, in the call's order, sent
    /// with it (submission key 3).
    std::vector<Bytes> bundles;
    /// For registering a person: the key made for them, sealed once signed;
    /// the console user it is for, linked once registered; and what the
    /// activity log records.
    std::shared_ptr<const crypto::openssl::KeyPair> new_key;
    std::string person;
    std::string activity;
    /// For a machine: its key is handed out once after registering, never
    /// kept (with what its setup needs).
    bool hand_out = false;
    bool agent = false;
    std::optional<std::string> model;
    std::optional<std::string> model_version;
    /// Signed by the organization's root key, after the owner's passkey
    /// (checked by the console; the statement carries no presence).
    bool as_organization = false;
    /// The console's own key for a machine of its own (the credential key):
    /// `new_key` sealed under this name once signed, kept, linked to nobody.
    std::optional<std::string> seal_as;
    /// The key sealed under `seal_as` when this was prepared (none, or a
    /// revoked actor's being replaced): sealing refuses if it changed since,
    /// so that two confirmations never overwrite each other's key.
    std::optional<crypto::PublicKey> seal_over;
    /// Its approval rules (spec v0.20) need more than its signer: once
    /// signed it is sent for approval, held at the node until enough of the
    /// people they name approve it, and registered then; it lapses at
    /// `lapses_at` otherwise.
    bool for_approval = false;
    protocol::Timestamp lapses_at = 0;
    /// For a machine's registration: the step that follows it (a
    /// machine.delegate intent), which the console takes by itself, signed
    /// by the organization, once a registration sent for approval is
    /// registered (only when an owner confirmed it).
    nlohmann::json then{};
};

inline constexpr protocol::Timestamp approval_lifetime = 2 * 60'000;

/// An approval of someone else's statement (spec v0.20), prepared for the
/// signed-in person's passkey tap: built and held by the console, given
/// once, within two minutes, signed with that person's sealed key.
struct PreparedApproval {
    std::string user;
    protocol::Approval approval;
    /// The approver's key id, which the challenge names.
    protocol::Id kid;
    /// The console's sealed key that signs it.
    std::string key;
    Bytes challenge;
    std::string origin;
    protocol::Timestamp expires = 0;
};

/// Statements held for approval at the node (spec v0.20, section 16;
/// node::LedgerApi::hold_for_approval, give_approval, withdraw_held, and
/// decline_held): holding one (the CBOR POST /v1/approvals takes), one
/// approval of a held one, withdrawing one, and a decline (a hint for its
/// preparer). Each answers through its callback, as the node's routes do.
struct ApprovalHooks {
    std::function<void(Bytes body, std::function<void(http::Response)>)> hold;
    std::function<void(const protocol::Id& statement, Bytes approval,
                       std::function<void(http::Response)>)>
        give;
    std::function<void(const protocol::Id& statement, std::function<void(http::Response)>)>
        withdraw;
    std::function<void(const protocol::Id& statement, const protocol::Id& approver,
                       std::function<void(http::Response)>)>
        decline;
};

/// Wrong recovery codes: at most this many a minute (each costs a scrypt),
/// and one checked at a time.
inline constexpr std::size_t max_recovery_failures = 5;
inline constexpr protocol::Timestamp recovery_failure_window = 60'000;

/// A ceremony must finish within five minutes; at most this many wait.
inline constexpr protocol::Timestamp ceremony_lifetime = 5 * 60'000;
inline constexpr std::size_t max_ceremonies = 256;

class Console {
public:
    /// Without services, every route that needs them answers 503.
    Console() = default;
    explicit Console(Services services);

    /// The origins it answers for. Until they are set (once the server knows
    /// its port), every request is refused.
    void set_origins(std::vector<Origin> origins);

    /// The ledger the node serves, which the console's views read (under its
    /// readers' lock). Until it is set, they answer 503.
    using RuntimeStatus = std::function<nlohmann::json()>;
    void set_ledger(const ledger::Ledger* ledger, RuntimeStatus runtime = {}) {
        const std::lock_guard lock(api_mutex_);
        ledger_ = ledger;
        runtime_ = std::move(runtime);
    }
    /// The search index served beside the node's ledger (search::Served),
    /// for searches and reports: none answers them 503.
    void set_search(search::Index* index) {
        const std::lock_guard lock(api_mutex_);
        search_ = index;
    }

    /// Registers a signed statement on the node's ledger, answering as
    /// POST /v1/statements would (through the callback): `body` is the signed
    /// statement, or, with `submission`, a submission (a record's
    /// registration with its sealed private data and files). Until it is
    /// set, approvals answer 503.
    using Submit =
        std::function<void(Bytes body, bool submission, std::function<void(http::Response)>)>;
    void set_submitter(Submit submit) {
        const std::lock_guard lock(api_mutex_);
        submit_ = std::move(submit);
    }

    /// The node's own API, for requests that come through this ledger's
    /// relay: answered as if they had come directly (the peer token
    /// decides). Until it is set, nothing waiting at the relay is answered.
    using NodeApi = std::function<void(http::Request, std::function<void(http::Response)>)>;
    void set_node_api(NodeApi api) {
        const std::lock_guard lock(api_mutex_);
        node_api_ = std::move(api);
    }

    /// A checkpoint from the node now (node::LedgerApi::checkpoint_now): for
    /// a ledger that has none yet, before a witness is asked.
    using Checkpointer = std::function<void(std::function<void(http::Response)>)>;
    void set_checkpointer(Checkpointer checkpoint) {
        const std::lock_guard lock(api_mutex_);
        checkpointer_ = std::move(checkpoint);
    }

    /// A record's evidence bundle from the node, without private data
    /// (node::LedgerApi::record_evidence). Until it is set, proofs answer 503.
    using Evidence =
        std::function<void(const protocol::Id& record, std::function<void(Result<Bytes>)>)>;
    void set_evidence(Evidence evidence) {
        const std::lock_guard lock(api_mutex_);
        evidence_ = std::move(evidence);
    }
    /// The ledger's registrar, run by the node with the console's machine
    /// key (node::LedgerApi::propose_call and held_calls): proposes a call
    /// (a call-proposal's CBOR) as the home's own staff, and lists the calls
    /// it holds. Until they are set, proposing online answers 503.
    using Propose = std::function<void(Bytes proposal, std::function<void(http::Response)>)>;
    using Held = std::function<http::Response()>;
    void set_registrar(Propose propose, Held held) {
        const std::lock_guard lock(api_mutex_);
        propose_ = std::move(propose);
        held_ = std::move(held);
    }

    /// Statements held for approval at the node (spec v0.20). Until they are
    /// set, sending for approval and approving answer 503.
    void set_approvals(ApprovalHooks hooks) {
        const std::lock_guard lock(api_mutex_);
        approvals_ = std::move(hooks);
    }

    /// The log keys the node signs with (node::ApiOptions::log_keys), by
    /// their public keys: the log key's rotation to a post-quantum one is
    /// prepared only to a key the node holds already, so that it signs with
    /// it the moment the rotation is registered (served_log_keys).
    void set_node_log_keys(std::vector<crypto::PublicKey> keys) {
        const std::lock_guard lock(api_mutex_);
        node_log_keys_ = std::move(keys);
    }

    /// Keeps a witness's cosignature of one of this ledger's checkpoints
    /// (node::LedgerApi::add_cosignature: `body` is [cosignature, witness
    /// key]). Until it is set, parties' cosignatures are not kept.
    using Cosignatures = std::function<void(Bytes body, std::function<void(http::Response)>)>;
    void set_cosignatures(Cosignatures keep) {
        const std::lock_guard lock(api_mutex_);
        cosignatures_ = std::move(keep);
    }
    /// Cosigns a party's checkpoint as its witness, for POST
    /// /v1/witness/cosign: with the console's witness key, opened for it
    /// (refused while locked), against what the witness at `<console>/witness`
    /// cosigned before (client::witness_cosign). A refusal is remembered for the
    /// Parties screen.
    [[nodiscard]] Result<Bytes> witness_cosign(ByteView request) const;

    /// Asks every party reached online, every `every` and whenever asked
    /// (poll_now), for the calls its registrar holds that concern this
    /// ledger, while the ledger is served; the Home inbox shows them.
    void start_polling(std::chrono::seconds every = std::chrono::seconds(60));
    /// Stops the console's own threads (polling, the relay, a batch of
    /// certificates) and waits for them: before the ledger and the API they
    /// use go. Once the server stopped taking requests.
    void stop_threads();
    void poll_now() const;
    void poll_peers() const;
    /// Parties' questions the console's machine answers by itself, on the
    /// polling thread (it waits on the ledger): those about the fields a kind
    /// lets it, once an owner let it (machine.answer), and only when the
    /// condition holds (claiming.cpp).
    void answer_questions() const;

    /// An instance's contract evidence from the node
    /// (node::LedgerApi::instance_evidence). Until it is set, proofs of
    /// things with rules answer 503.
    void set_instance_evidence(Evidence evidence) {
        const std::lock_guard lock(api_mutex_);
        instance_evidence_ = std::move(evidence);
    }

    /// Called once the console is set up or unlocked, when the ledger's API
    /// can open (DeferredApi::open_now).
    void set_on_ready(std::function<void()> ready) {
        const std::lock_guard lock(api_mutex_);
        on_ready_ = std::move(ready);
    }

    /// Answers a request whose path is /console or under /console/.
    [[nodiscard]] http::Response handle(const http::Request& request) const;
    /// The same through `respond`: an approval's answer comes when the ledger
    /// has registered it, so the caller's thread never waits for the writer.
    using Respond = std::function<void(http::Response)>;
    void handle(const http::Request& request, Respond respond) const;

    /// Where this console's API is reached: its public URL, or its first
    /// name on this computer; empty until it listens. Its certificates'
    /// addresses, and its credentials' issuer, name it.
    [[nodiscard]] std::string api_url() const;

private:
    [[nodiscard]] http::Response route(const http::Request& request) const;
    /// The answer to a request that fails the checks every request passes
    /// first (the console started, its Host, its Origin); nothing if it passes.
    [[nodiscard]] std::optional<http::Response> refuse(const http::Request& request) const;
    /// What a person's confirmation sends to the ledger: the signed
    /// statement, or a submission; and the uploads it used, forgotten once
    /// it is registered.
    struct Signing {
        Bytes body;
        bool submission = false;
        std::vector<std::string> uploads;
        /// Done once the ledger has registered it (a person linked, the
        /// activity log).
        std::function<void(const protocol::Id& statement)> after{};
        /// Sent for approval instead (spec v0.20): the hold request POST
        /// /v1/approvals takes, and when the statement lapses.
        std::optional<Bytes> hold{};
        protocol::Timestamp lapses_at{};
        /// What follows it once registered, when it is held: kept in a file
        /// of the console's (`follow_up`), so that a restart loses nothing
        /// but what is kept in memory only.
        nlohmann::json follow{};
    };
    /// Checks a confirmation's passkey tap and signs its statement: what to
    /// send, or the answer that refuses it.
    [[nodiscard]] std::variant<Signing, http::Response>
    sign_approval(const http::Request& request) const;
    /// Once the ledger answered a confirmation: on success, its uploads are
    /// forgotten and what follows it is done.
    void registered_now(const Signing& signing, const http::Response& registered) const;
    /// Sends what a confirmation signed: registered, or held for approval
    /// (then what follows it waits until it is registered).
    void send_signed(Signing signing, std::function<void(http::Response)> respond) const;
    /// Waits for an answer given through a callback (the node answers once
    /// its writer has), at most 30 seconds.
    [[nodiscard]] static http::Response
    wait_for(const std::function<void(std::function<void(http::Response)>)>& start);
    [[nodiscard]] http::Response upload_route(const http::Request& request) const;
    /// A registration's statement body and draft from the page's intent, or
    /// why there is none.
    [[nodiscard]] std::variant<std::pair<protocol::RecordRegisterBody, Draft>, std::string>
    register_draft(const nlohmann::json& intent, const std::string& user) const;
    /// Removes uploads (and their files).
    void forget_uploads(const std::vector<std::string>& ids) const;
    [[nodiscard]] bool ready() const noexcept;
    /// Who signed this request: the session's user, or the 401 to answer.
    struct Signed {
        std::string token;
        Session session;
        std::string user;
        Role role = Role::viewer;
    };
    [[nodiscard]] std::variant<Signed, http::Response>
    authenticate(const http::Request& request) const;
    [[nodiscard]] http::Response session_route(const http::Request& request) const;
    [[nodiscard]] http::Response home_route(const Signed& who) const;
    [[nodiscard]] http::Response node_route(const Signed& who) const;
    [[nodiscard]] http::Response things_route(const http::Request& request) const;
    /// GET /console/api/search/records|instances and
    /// /console/api/reports/records|instances: the node API's query
    /// parameters; reports also as CSV (format=csv).
    [[nodiscard]] http::Response search_route(const http::Request& request) const;
    [[nodiscard]] http::Response settings_route(const http::Request& request) const;
    /// The archives that keep this ledger (archives.cpp; spec section 16):
    /// GET /console/api/archives, each with the latest checkpoint it
    /// answers; POST {"url"} adds one once it answers a checkpoint this
    /// ledger made, POST {"remove"} removes one. Owners and admins only, and
    /// changed only while the console is unlocked.
    [[nodiscard]] http::Response archives_route(const http::Request& request) const;
    /// The archives' addresses of the record published under `token`, which
    /// its link names after its own (none when the list cannot be read).
    [[nodiscard]] std::vector<std::string> archive_links_of(std::string_view token) const;
    /// Whether a certificate's link can name every one of `archives`.
    [[nodiscard]] bool archive_links_fit(const protocol::Id& ledger,
                                         const std::vector<node::ArchiveLink>& archives) const;
    [[nodiscard]] http::Response kinds_route(const http::Request& request) const;
    [[nodiscard]] http::Response projects_route(const http::Request& request) const;
    /// /console/api/rules/...: the compiler on a sheet or a source.
    [[nodiscard]] http::Response rules_route(const http::Request& request) const;
    /// Things with rules (instances.cpp): a deployed contract as a .boc
    /// (Bo only), what its calls take (`bo calls` in the child), a
    /// contract's page, a thing's page, a call built from an intent, and a
    /// call run on the state before the tap.
    [[nodiscard]] std::optional<Bytes> deployed_boc(const protocol::Id& contract) const;
    [[nodiscard]] std::variant<nlohmann::json, http::Response>
    contract_calls(const Signed& who, const protocol::Id& contract, const std::string& language,
                   const std::vector<std::string>& more = {}) const;
    [[nodiscard]] http::Response contract_route(const Signed& who, const protocol::Id& contract,
                                                const http::Request& request) const;
    [[nodiscard]] http::Response instance_route(const http::Request& request) const;
    [[nodiscard]] std::variant<protocol::ContractCallBody, http::Response>
    call_body(const Signed& who, const nlohmann::json& intent, const std::string& action) const;
    [[nodiscard]] nlohmann::json dry_run(const protocol::LedgerState& state,
                                         const protocol::Statement& statement,
                                         const protocol::ActorState& actor,
                                         const std::string& language) const;
    /// Proposal and consent files (exchange.cpp): a ledger's name for people
    /// (this ledger's organization, or a peer's name), a file from the
    /// person's upload or opened on this computer, reading one, writing a proposal and a consent
    /// file, a consent's registration drafted from a proposal, and a call citing consent files.
    [[nodiscard]] std::string ledger_name(const protocol::LedgerState& state,
                                          const protocol::Id& ledger) const;
    [[nodiscard]] std::variant<protocol::ExchangeFile, http::Response>
    uploaded_file(const Signed& who, const std::string& upload) const;
    [[nodiscard]] http::Response exchange_read_route(const http::Request& request) const;
    [[nodiscard]] std::variant<std::string, http::Response>
    take_opened(const Signed& who, const std::string& id) const;
    void exchange_proposal_route(const http::Request& request, Respond respond) const;
    void exchange_consent_route(const http::Request& request, Respond respond) const;
    /// Parties (parties.cpp): invitations out and in, the parties; the
    /// calls they hold for this ledger's consent, one opened as a
    /// proposal, and a consent sent to its home; and this console's own API
    /// URL, an upload made here, a proposal or consent read for the page.
    [[nodiscard]] http::Response parties_route(const http::Request& request) const;
    [[nodiscard]] http::Response inbox_route(const http::Request& request) const;
    [[nodiscard]] http::Response inbox_open_route(const http::Request& request) const;
    void exchange_send_route(const http::Request& request, Respond respond) const;
    [[nodiscard]] std::string store_upload(const std::string& user, const std::string& name,
                                           const Bytes& content) const;
    [[nodiscard]] std::variant<nlohmann::json, http::Response>
    read_exchange(const Signed& signer, const protocol::ExchangeFile& file,
                  const std::string& language) const;
    /// Documents between parties (access.cpp): the lists, a request
    /// received, a delivery opened, dismissing a request; a request or a
    /// receipt sent to its party, a grant's delivery made; an access
    /// record's registration drafted; and deliveries fetched for this
    /// ledger's open requests (each poll).
    [[nodiscard]] http::Response access_route(const http::Request& request) const;
    void access_send_route(const http::Request& request, Respond respond) const;
    void access_deliver_route(const http::Request& request, Respond respond) const;
    /// The claim `body` names, answering a request for a condition, kept
    /// for the asker to fetch (v0.15).
    void deliver_answer(const Signed& signer, const nlohmann::json& body, Respond respond) const;
    [[nodiscard]] std::variant<std::pair<protocol::RecordRegisterBody, Draft>, http::Response>
    access_draft(const Signed& who, const nlohmann::json& intent) const;
    void poll_deliveries() const;
    /// People (people.cpp): the People screen's list and changes; one step
    /// of approving a person (their actor, their passkeys, what they may do)
    /// or revoking a delegation; the console's users changed under its
    /// lock; the activity log; tokens (GET/POST /console/api/tokens) and the
    /// log's view (GET /console/api/activity).
    [[nodiscard]] http::Response people_route(const http::Request& request) const;
    struct PersonStep {
        PersonStep(protocol::Body b, std::shared_ptr<const crypto::openssl::KeyPair> k,
                   std::string p, std::string a)
            : body(std::move(b)), new_key(std::move(k)), person(std::move(p)),
              activity(std::move(a)) {}
        protocol::Body body;
        std::shared_ptr<const crypto::openssl::KeyPair> new_key;
        std::string person;
        std::string activity;
        bool hand_out = false;
        bool agent = false;
        std::optional<std::string> model;
        std::optional<std::string> model_version;
        bool as_organization = false;
        /// See Prepared::seal_as and seal_over.
        std::optional<std::string> seal_as;
        std::optional<crypto::PublicKey> seal_over;
    };
    [[nodiscard]] std::variant<PersonStep, http::Response>
    person_step(const Signed& who, const nlohmann::json& intent) const;
    void change_people(const std::function<void(People&)>& change) const;
    void log_activity(const std::string& user, std::string action,
                      nlohmann::json detail = nlohmann::json::object()) const;
    [[nodiscard]] http::Response tokens_route(const http::Request& request) const;
    [[nodiscard]] http::Response activity_route(const http::Request& request) const;
    /// Certificates (certifying.cpp): GET /console/api/certificates, the
    /// kinds that print fields (and whether the console's machine may issue
    /// each) and the certificates published; POST .../check, a table's rows;
    /// POST .../batch, a batch for an owner's or admin's passkey, and POST
    /// .../start with it, after which the machine issues and publishes each
    /// row on `certifier_`, followed with GET .../batch/ID; .../TOKEN/qr and
    /// .../TOKEN/page (?language=), and DELETE .../TOKEN to withdraw one.
    [[nodiscard]] http::Response certificates_route(const http::Request& request) const;
    [[nodiscard]] http::Response batch_start_route(const http::Request& request) const;
    /// POST .../TOKEN/credential: the certificate as a W3C Verifiable
    /// Credential (spec/credentials.md), signed by the console's credential
    /// key, which endorses the record as it the first time.
    [[nodiscard]] http::Response issue_credential(const Signed& signer,
                                                  const Certificate& certificate,
                                                  const std::string& address) const;
    struct Batch {
        std::string user;
        Kind kind;
        std::vector<CertificateRow> rows;
        /// Its list of what was issued (issued_list).
        std::filesystem::path list;
        Bytes challenge;
        std::string origin;
        protocol::Timestamp expires = 0;
        /// "waiting" (for the passkey), "checking", "running", "done", or
        /// "failed" (with `problem`: the same table again carries on).
        std::string state = "waiting";
        std::size_t total = 0;
        std::size_t already = 0;
        std::size_t issued = 0;
        std::string problem;
    };
    struct Run {
        Run(std::string i, Batch b) : id(std::move(i)), batch(std::move(b)) {}
        std::string id;
        Batch batch;
    };
    void issue(Run& run, const std::stop_token& stop) const;
    /// The console's machine on the ledger, if the first run made it.
    [[nodiscard]] std::optional<protocol::Id>
    machine_actor(const protocol::LedgerState& state) const;
    /// The console's credential key on the ledger: the device whose key it
    /// keeps sealed as credential_key_name, if registered and unrevoked.
    [[nodiscard]] std::optional<protocol::Id>
    credential_actor(const protocol::LedgerState& state) const;
    /// That key's public half, if the console keeps one.
    [[nodiscard]] std::optional<crypto::PublicKey> credential_public_key() const;
    [[nodiscard]] std::filesystem::path issued_list(const Kind& kind, std::string_view table) const;
    [[nodiscard]] std::vector<Certificate>
    certificates_now(const protocol::LedgerState& state) const;
    /// A record a person registered, of a kind that prints fields: published
    /// at once with those fields disclosed.
    void publish_certificate(const protocol::Id& record, const std::string& type,
                             const std::vector<protocol::RecordField>& fields) const;
    /// GET /console/api/qr?text=LINK: a QR code (SVG) for a link to this
    /// console's own pages (qr.cpp).
    [[nodiscard]] http::Response qr_route(const http::Request& request) const;
    /// Backups (backups.cpp): one now (POST /console/api/backup), one a day
    /// from the poller while unlocked and a folder is set, and the last
    /// one's result for Home and Settings.
    BackupStatus back_up_now(const std::string& by) const;
    void maybe_back_up() const;
    [[nodiscard]] nlohmann::json backup_view() const;
    [[nodiscard]] nlohmann::json backup_view(const BackupStatus& status) const;
    [[nodiscard]] http::Response backup_route(const http::Request& request) const;
    /// Automation (automation.cpp): machines, requests, and what is due
    /// (GET /console/api/automation); a machine's key handed out once with
    /// its token and setup (POST .../setup); one step of adding a machine.
    [[nodiscard]] http::Response automation_route(const http::Request& request) const;
    [[nodiscard]] std::variant<PersonStep, http::Response>
    machine_step(Role role, const nlohmann::json& intent) const;
    /// A machine's key after its registration, for one download within ten
    /// minutes, by the user who approved it.
    struct Handed {
        std::shared_ptr<const crypto::openssl::KeyPair> key;
        std::string user;
        std::string name;
        bool agent = false;
        std::optional<std::string> model;
        std::optional<std::string> model_version;
        protocol::Timestamp expires = 0;
        /// Its delegation once it is signed (hex): sent for approval, it is
        /// set up from Automation once registered.
        std::string delegation{};
    };
    /// Grants a machine sent for approval what it may do, once its
    /// registration is registered: the step an owner confirmed with it,
    /// signed by the organization, and sent on (held again if it needs
    /// approvals).
    void continue_machine(const std::string& by, const protocol::Id& actor,
                          nlohmann::json intent) const;
    /// Witnessing (witnessing.cpp): each poll follows the parties' ledgers
    /// (their genesis fetched) and asks those with a witness key to cosign
    /// this ledger's latest checkpoint; what each answered, for the Parties
    /// screen.
    void poll_witnessing() const;
    [[nodiscard]] nlohmann::json witnessing_view(const node::Peer& peer) const;
    /// Public witnesses (witnessing.cpp): the ones this ledger registered
    /// with and the ones this build knows; registering with one, and
    /// stopping. Each poll asks them as serve does. A cosignature is kept
    /// through the node's writer (HTTP status; 504 if it did not answer).
    [[nodiscard]] http::Response witnesses_route(const http::Request& request) const;
    [[nodiscard]] int keep_cosignature(Bytes body) const;
    /// Being reached through a relay (relaying.cpp): which relay (one of the
    /// public witnesses this ledger registered with, whose server runs one),
    /// stopping; and the thread that answers what waits there.
    [[nodiscard]] http::Response relay_route(const http::Request& request) const;
    void relay_loop(const std::stop_token& stop) const;
    /// What a party's registrar last answered: its calls (JSON text), or why
    /// it could not be asked.
    struct PeerInbox {
        protocol::Id ledger;
        std::string calls = "[]";
        std::string problem;
        protocol::Timestamp at = 0;
    };
    /// Proposes a call to this ledger's registrar, which holds it until the
    /// consents it waits for come online, then records it.
    void exchange_propose_route(const http::Request& request, Respond respond) const;
    /// The calls the registrar holds on an instance, for its page.
    [[nodiscard]] nlohmann::json held_on(const protocol::Id& instance) const;
    [[nodiscard]] std::variant<std::pair<protocol::RecordRegisterBody, Draft>, http::Response>
    consent_draft(const Signed& who, const nlohmann::json& intent) const;
    /// Claims (claiming.cpp): a claim on a record, its conditions as typed,
    /// checked against the record's private data (a condition that does not
    /// hold gets none unless asked), drafted for the person's tap; and a
    /// claim's facts for its page.
    [[nodiscard]] std::variant<std::pair<protocol::RecordRegisterBody, Draft>, http::Response>
    claim_draft(const Signed& who, const nlohmann::json& intent) const;
    /// Whether an owner let the console's machine answer by itself.
    [[nodiscard]] bool answers_by_itself(const protocol::LedgerState& state) const;
    [[nodiscard]] nlohmann::json claim_view(const protocol::LedgerState& state,
                                            const protocol::RecordState& record,
                                            const protocol::RecordRegisterBody& body) const;
    struct Cited {
        protocol::ContractCallBody body;
        std::vector<Bytes> bundles;
    };
    [[nodiscard]] std::variant<Cited, http::Response>
    cited_call(const Signed& who, const nlohmann::json& intent) const;
    /// What the compiler answered, and the files it wrote that were asked
    /// for.
    struct CompilerRun {
        nlohmann::json answer;
        std::map<std::string, Bytes> files;
    };
    /// Runs `compiler bo ARGS... --json --max-memory N` for this session's
    /// user, with `files` written to a private directory first (an argument
    /// naming one of them, or one of `outputs`, becomes its path): the
    /// compiler's JSON and the `outputs` it wrote, or the answer that says
    /// why there is none.
    [[nodiscard]] std::variant<CompilerRun, http::Response>
    run_compiler(const Signed& who, std::vector<std::string> args,
                 const std::vector<std::pair<std::string, std::string>>& files,
                 const std::vector<std::string>& outputs = {}) const;
    /// GET /console/api/rules: the contracts deployed on the ledger.
    [[nodiscard]] http::Response contracts_route(const Signed& who) const;
    /// A contract's deploy, built from a source by the compiler, or why not.
    [[nodiscard]] std::variant<protocol::ContractDeployBody, http::Response>
    deploy_body(const Signed& who, const std::string& source) const;
    /// GET /console/api/records/ID, and .../ID/files/INDEX (a kept file).
    [[nodiscard]] http::Response record_route(const http::Request& request) const;
    /// POST /console/api/proof: a record's evidence with the fields and
    /// files the person chose to disclose, as a file.
    void proof_route(const http::Request& request, Respond respond) const;
    /// Range proofs (ranges.cpp, spec v0.22). POST
    /// /console/api/records/ID/openings: the openings of the record's
    /// provable values (all, or the fields named), each checked against its
    /// commitment, as a range openings file for the holder they belong to;
    /// owners and admins only, since it holds the values. POST
    /// /console/api/prove: the record's evidence with range proofs made from
    /// the vault's openings ({record, ranges: [{field, at_least, at_most}],
    /// context}), for those who may read its private data; made off the
    /// ledger's writer, verified, and answered as JSON with the file and the
    /// report's provable values and range proofs.
    [[nodiscard]] http::Response openings_route(const http::Request& request) const;
    void prove_route(const http::Request& request, Respond respond) const;
    /// Whether this user may read a record's private data: owners and
    /// admins every record's, members those they registered and those of
    /// types their delegations let them register, viewers none.
    [[nodiscard]] bool may_read_private(const Signed& who, const protocol::LedgerState& state,
                                        const protocol::RecordState& record) const;
    /// A record's registration, as its log entry holds it.
    [[nodiscard]] std::optional<protocol::RecordRegisterBody>
    registration(const protocol::LedgerState& state, const protocol::Id& record) const;
    /// The record's private data, opened with the console's vault key and
    /// checked against the ledger; nothing if it cannot be.
    [[nodiscard]] std::optional<client::Vault> private_data(const protocol::LedgerState& state,
                                                            const protocol::Id& record) const;
    /// Scripts and sources (provenance.cpp). GET /console/api/scripts: the
    /// ledger's scripts, approved and withdrawn, with the ledger's hash and
    /// whether this user may approve one; GET .../scripts/ID, one.
    [[nodiscard]] http::Response scripts_route(const http::Request& request) const;
    /// GET /console/api/sources: what a registration may name as where it
    /// came from: this ledger's live records of kinds, newest first, and the
    /// approved scripts.
    [[nodiscard]] http::Response sources_route(const http::Request& request) const;
    /// POST /console/api/records/ID/source-proofs: the proof of one of the
    /// record's sources on another ledger (an upload: that ledger's
    /// evidence), checked and kept with it, in place of the one before.
    [[nodiscard]] http::Response source_proof_route(const http::Request& request) const;
    /// A script's approval from the page's intent: its name, version,
    /// runtime, whether deterministic, and its files' paths, sizes, and
    /// digests (computed in the browser, which never sends the files); its
    /// note committed as its one field.
    [[nodiscard]] std::variant<std::pair<protocol::RecordRegisterBody, Draft>, http::Response>
    script_draft(const nlohmann::json& intent) const;
    /// A script's withdrawal: its record revoked, with a reason.
    [[nodiscard]] std::variant<protocol::RecordRevokeBody, http::Response>
    script_withdrawal(const nlohmann::json& intent) const;
    /// A registration's sources, its script, and its sources' proofs, from
    /// the intent, checked as the ledger checks them: into `body` and
    /// `draft`, or why not.
    [[nodiscard]] std::optional<std::string> provenance_draft(const nlohmann::json& intent,
                                                              const std::string& user,
                                                              protocol::RecordRegisterBody& body,
                                                              Draft& draft) const;
    /// What an approval shows of where a statement comes from: a
    /// registration's sources (with their kinds or ledgers' names), the
    /// script its provenance names, and the script a revocation withdraws.
    [[nodiscard]] nlohmann::json provenance_summary(const protocol::LedgerState& state,
                                                    const protocol::Statement& statement) const;
    /// A log entry's statement, and when the ledger registered it.
    struct Logged {
        protocol::Statement statement;
        protocol::Timestamp registered_at = 0;
    };
    [[nodiscard]] std::optional<Logged> logged(std::uint64_t index) const;
    /// A script's record as the Scripts screen shows it.
    [[nodiscard]] nlohmann::json script_view(const protocol::LedgerState& state,
                                             const protocol::RecordState& record) const;
    /// Where a record came from, for its page: each source with where it
    /// stood when the record was registered and where it stands now, and
    /// the script its registration names. Sources on other ledgers are
    /// filled in by `add_kept_proofs`, outside the ledger's lock.
    [[nodiscard]] nlohmann::json made_from(const protocol::LedgerState& state,
                                           const protocol::RecordState& record,
                                           const protocol::RecordRegisterBody& body) const;
    /// Each source on another ledger whose proof is kept here: its
    /// organization, type, and statuses, as the proof shows them.
    void add_kept_proofs(nlohmann::json& made, const protocol::Id& record,
                         const std::vector<protocol::Source>& sources,
                         const protocol::Id& ledger) const;
    /// Evidence for decades (long_term.cpp, spec v0.21). GET
    /// /console/api/long-term: the ledger's long-term status (as GET
    /// /v1/status gives it), the conversion's steps, and what holds it up;
    /// POST .../checkpoint, the conversion's checkpoint with the new log
    /// key; POST .../renew, a proof file of this ledger renewed with its
    /// newest attested checkpoint (client::renew_bundle).
    [[nodiscard]] http::Response long_term_route(const http::Request& request) const;
    [[nodiscard]] nlohmann::json long_term_view(Role role) const;
    [[nodiscard]] http::Response renew_route(const Signed& who, const nlohmann::json& body) const;
    /// The status as node::LongTermWatch gives it, reading what the ledger
    /// stored since the last call; null without a ledger.
    [[nodiscard]] nlohmann::json long_term_status() const;
    /// The conversion's next rotation (long-term.convert): the log key's,
    /// then the top key's, to the console's next key (ML-DSA-65), signed by
    /// the organization after an owner's passkey.
    [[nodiscard]] std::variant<PersonStep, http::Response>
    long_term_step(const Signed& who, const nlohmann::json& intent) const;
    /// Once the ledger has rotated to a next key the console keeps sealed,
    /// that key takes its key's own name ("log", "root"), and the one it
    /// replaced is kept as retired. Any thread; nothing if locked.
    void settle_long_term_keys() const;
    /// After one of the conversion's rotations is registered: the keys
    /// settled; and with `go_on` (it waited for approvals, and an owner sent
    /// it), the next rotation signed by the organization and sent by itself
    /// (held again if it needs approvals), or, with none left, the
    /// checkpoint.
    void continue_long_term(const std::string& by, bool go_on) const;
    [[nodiscard]] nlohmann::json settings_view(Role role) const;
    [[nodiscard]] http::Response enroll_begin(const http::Request& request) const;
    [[nodiscard]] http::Response enroll_finish(const http::Request& request) const;
    [[nodiscard]] http::Response sign_in_begin(const http::Request& request) const;
    [[nodiscard]] http::Response sign_in_finish(const http::Request& request) const;
    [[nodiscard]] http::Response unlock_route(const http::Request& request) const;
    [[nodiscard]] http::Response prepare_route(const http::Request& request) const;
    [[nodiscard]] http::Response approve_route(const http::Request& request) const;
    /// Approvals (approvals.cpp, spec v0.20). GET /console/api/approvals:
    /// what waits for the signed-in person's approval (statements held at
    /// the node that a rule names them for, and contracts' proposals they
    /// may approve) and what they sent for approval, with what became of it;
    /// GET .../ID, one held statement with its signed bytes and shown
    /// fields, for the page to check; POST .../ID/prepare, an approval for
    /// the person's passkey tap.
    [[nodiscard]] http::Response approvals_route(const http::Request& request) const;
    /// POST .../ID/approve (the tap: the approval, signed with the person's
    /// sealed key, goes to the node, which registers the statement once its
    /// rules are met), POST .../ID/decline (a hint for its preparer), and
    /// DELETE .../ID (withdrawn, by its signer or an owner or admin).
    void approvals_write(const http::Request& request,
                         std::function<void(http::Response)> respond) const;
    [[nodiscard]] static bool approvals_write_path(const http::Request& request);
    /// GET /console/api/guardians: the organization's guardians in effect
    /// (spec v0.20), every setting, who could be one, and the settings
    /// waiting for approvals.
    [[nodiscard]] http::Response guardians_route(const http::Request& request) const;
    /// A guardian setting (guardians.set, guardians.remove), signed by the
    /// organization after an owner's passkey: checked here as the ledger
    /// will check it, with the warnings of the spec in words.
    [[nodiscard]] std::variant<PersonStep, http::Response>
    guardians_step(const Signed& who, const nlohmann::json& intent) const;
    /// The proposals contracts keep on this ledger's things, waiting for
    /// approvals (Bo, requirements of approvals): each with who proposed it
    /// and who approved it, and, for `actor`, whether they may approve it
    /// now (a dry run of their `approve`), with `instance` only that thing's.
    [[nodiscard]] nlohmann::json proposals_json(const protocol::LedgerState& state,
                                                const std::optional<protocol::Id>& actor,
                                                const std::optional<protocol::Id>& instance,
                                                const std::string& language) const;
    /// What a statement prepared for confirmation needs (spec v0.20): each
    /// rule that applies, the signer counted when the rule names it, and
    /// whether others must approve it.
    [[nodiscard]] static nlohmann::json approvals_needed(const protocol::LedgerState& state,
                                                         const protocol::Statement& statement,
                                                         bool signer_verified);
    /// What follows statements sent for approval (spec v0.20), once they
    /// are registered: each kept as a file under the console's folder
    /// (follow-ups/<statement id>.json), {"by", "activity", "detail",
    /// "link": {"user", "key"}, "certificate": type, "recovery": {"user"},
    /// "machine": intent, "until"}; done once the ledger has the statement,
    /// and forgotten once it lapsed, was withdrawn, or was dropped.
    void keep_follow_up(const std::string& statement, nlohmann::json what) const;
    /// Runs what follows statements registered since; any thread, one at a
    /// time (another run meanwhile returns at once).
    void follow_up() const;
    void run_follow_up(const protocol::Id& statement, const nlohmann::json& what) const;
    /// A lost passkey: the recovery code opens the console and begins
    /// registering a new passkey for the owner, whose passkeys the root key
    /// then replaces with it on the ledger.
    [[nodiscard]] http::Response recover_begin(const http::Request& request) const;
    [[nodiscard]] http::Response recover_finish(const http::Request& request) const;
    struct Recovery {
        Bytes statement;
        std::string user;
        protocol::PresenceCredential passkey;
        /// The new passkey's PRF output, if it gave one: its slot.
        std::string prf;
        /// While guardians guard it (spec v0.20): sent for their approval,
        /// and done once they have approved it, before it lapses.
        bool for_approval = false;
        protocol::Timestamp lapses_at = 0;
        nlohmann::json needs{};
    };
    /// Registers a recovery's statement, or sends it for the guardians'
    /// approval: the answer for the recovery page.
    void send_recovery(std::shared_ptr<const Recovery> recovery,
                       std::function<void(http::Response)> respond) const;
    /// The console's side of a recovery, once the ledger has the new
    /// passkey: it is the owner's only one in the console, the lost ones'
    /// slots go, its PRF output (if any) gets one, and the owner's sessions
    /// end. The answer that refuses it, if it cannot be done.
    [[nodiscard]] std::optional<http::Response>
    apply_recovery(const std::string& user, const protocol::PresenceCredential& passkey,
                   const std::string& prf) const;
    /// Checks a recovery's new passkey and signs the statement that makes it
    /// the owner's only one: the plan, or the answer that refuses it.
    [[nodiscard]] std::variant<Recovery, http::Response>
    recovery_plan(const http::Request& request) const;
    /// Once the ledger registered it: the console's users and keys follow,
    /// the owner's other sessions end, and a new one begins.
    [[nodiscard]] http::Response finish_recovery(const Recovery& recovery,
                                                 const http::Response& registered) const;
    /// A passkey registration's options for `name`, excluding `exclude`.
    /// With `prf`, the passkey is asked for its PRF output at once, so that
    /// it unlocks the console's keys from its first use.
    [[nodiscard]] nlohmann::json registration_options(ByteView challenge, std::string_view rp_id,
                                                      std::string_view name,
                                                      const std::vector<Bytes>& exclude,
                                                      bool prf) const;
    /// Checks a registration's answer to `ceremony`: the new passkey, or the
    /// answer that refuses it.
    [[nodiscard]] std::variant<protocol::PresenceCredential, http::Response>
    registered_passkey(const nlohmann::json& body, const Ceremony& ceremony) const;
    /// The salt every PRF evaluation of this console uses (made once).
    [[nodiscard]] std::string prf_salt() const;
    /// After a passkey signed in: unlock with its PRF output, or, unlocked,
    /// give it a slot when its user may.
    void use_prf(const User& user, ByteView credential, std::string_view prf) const;
    [[nodiscard]] nlohmann::json key_state() const;
    /// Stores a ceremony and returns its id; nothing if too many wait.
    [[nodiscard]] std::optional<std::string> begin(Ceremony ceremony) const;
    /// Takes (and forgets) a ceremony that has not expired.
    [[nodiscard]] std::optional<Ceremony> take(std::string_view id) const;

    Services services_;
    [[nodiscard]] const ledger::Ledger* ledger() const {
        const std::lock_guard lock(api_mutex_);
        return ledger_;
    }
    [[nodiscard]] search::Index* search_index() const {
        const std::lock_guard lock(api_mutex_);
        return search_;
    }
    [[nodiscard]] Submit submitter() const {
        const std::lock_guard lock(api_mutex_);
        return submit_;
    }
    [[nodiscard]] Evidence evidence() const {
        const std::lock_guard lock(api_mutex_);
        return evidence_;
    }
    [[nodiscard]] Evidence instance_evidence() const {
        const std::lock_guard lock(api_mutex_);
        return instance_evidence_;
    }
    [[nodiscard]] Propose proposer() const {
        const std::lock_guard lock(api_mutex_);
        return propose_;
    }
    [[nodiscard]] Held held() const {
        const std::lock_guard lock(api_mutex_);
        return held_;
    }
    [[nodiscard]] Cosignatures cosignatures() const {
        const std::lock_guard lock(api_mutex_);
        return cosignatures_;
    }
    [[nodiscard]] ApprovalHooks approval_hooks() const {
        const std::lock_guard lock(api_mutex_);
        return approvals_;
    }
    [[nodiscard]] Checkpointer checkpointer() const {
        const std::lock_guard lock(api_mutex_);
        return checkpointer_;
    }
    [[nodiscard]] std::vector<crypto::PublicKey> node_log_keys() const {
        const std::lock_guard lock(api_mutex_);
        return node_log_keys_;
    }
    /// Tells the node the ledger's API may open (set up, or unlocked).
    void ready_now() const;

    mutable std::mutex api_mutex_;
    const ledger::Ledger* ledger_ = nullptr;
    RuntimeStatus runtime_;
    search::Index* search_ = nullptr;
    Submit submit_;
    NodeApi node_api_;
    Checkpointer checkpointer_;
    Evidence evidence_;
    Evidence instance_evidence_;
    Propose propose_;
    Held held_;
    Cosignatures cosignatures_;
    ApprovalHooks approvals_;
    std::vector<crypto::PublicKey> node_log_keys_;
    std::function<void()> on_ready_;
    mutable std::mutex mutex_;
    std::vector<Origin> origins_;
    mutable std::map<std::string, Ceremony> ceremonies_;
    mutable std::map<std::string, Prepared> prepared_;
    mutable std::map<std::string, PreparedApproval> prepared_approvals_;
    /// A recovery's new passkey's PRF output while the recovery waits for
    /// the guardians, by its statement's id: in memory only (a secret), so
    /// that the passkey unlocks the console once registered; after a
    /// restart it gets its slot at its first sign-in instead.
    mutable std::map<std::string, std::string> recovery_prf_;
    /// One run of the follow-ups at a time.
    mutable std::mutex follow_mutex_;
    mutable std::map<std::string, Upload> uploads_;
    /// The sessions the compiler runs for now (one run each).
    mutable std::set<std::string> compiling_;
    /// Uploads left by an earlier run are removed at the first upload.
    mutable bool uploads_swept_ = false;
    /// When recovery codes were refused lately, and whether one is being
    /// checked.
    mutable std::vector<protocol::Timestamp> recovery_failures_;
    /// When sign-ins failed lately: each costs a signature check.
    mutable std::vector<protocol::Timestamp> sign_in_failures_;
    mutable bool checking_recovery_ = false;
    mutable std::map<std::string, PeerInbox> inbox_;
    /// This ledger's requests whose grant the party withdrew or let expire
    /// (its API answered 410), by id.
    mutable std::set<std::string> ended_;
    /// Why this console's witness last refused a ledger's checkpoint (by
    /// ledger id), and why a party last did not cosign this ledger's (by
    /// name); cleared by the next cosignature.
    mutable std::map<std::string, std::string> refused_;
    mutable std::map<std::string, std::string> not_cosigned_;
    /// Why a public witness last did not cosign this ledger's (by name).
    mutable std::map<std::string, std::string> public_not_cosigned_;
    /// Why the relay last could not be reached or answered ("" when fine).
    mutable std::string relay_problem_;
    /// This ledger as it reaches parties through their relays: the served
    /// ledger, the log key while unlocked, cosignatures kept by the node.
    client::RelaySender relay_sender_;
    mutable std::map<std::string, Handed> handed_;
    mutable std::map<std::string, Batch> batches_;
    /// One batch of certificates at a time, issued on its own thread.
    mutable std::mutex certify_mutex_;
    mutable std::jthread certifier_;
    /// One backup at a time.
    mutable std::mutex backup_mutex_;
    /// The ledger's long-term status, read once per cosignature and token.
    mutable node::LongTermWatch long_term_watch_;
    /// The console's next keys made, and settled, one at a time.
    mutable std::mutex long_term_mutex_;
    /// One credential issued at a time, so that two never take one status
    /// list entry; and the credential key sealed under it.
    mutable std::mutex credential_mutex_;
    mutable std::mutex poll_mutex_;
    mutable std::condition_variable_any poll_wake_;
    mutable bool poll_asked_ = false;
    /// Deliveries and messages to parties on their own threads.
    mutable Tasks tasks_;
    /// Last, so that they stop before everything they read goes.
    std::jthread poller_;
    std::jthread relayer_;
};

} // namespace kanhe::console
