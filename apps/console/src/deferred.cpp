// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <string>
#include <utility>

#include <kanhe/console/deferred.hpp>

#include "responses.hpp"

namespace kanhe::console {

DeferredApi::DeferredApi(std::shared_ptr<Console> console, Open open)
    : console_(std::move(console)), open_(std::move(open)) {}

bool DeferredApi::open_now() {
    const std::lock_guard lock(mutex_);
    if (api_) {
        return true;
    }
    api_ = open_();
    node::LedgerApi* api = api_.get();
    console_->set_ledger(&api->ledger(), [api] { return api->runtime_status(); });
    console_->set_evidence([api](const protocol::Id& record, auto done) {
        api->record_evidence(record, std::move(done));
    });
    console_->set_instance_evidence([api](const protocol::Id& instance, auto done) {
        api->instance_evidence(instance, std::move(done));
    });
    console_->set_registrar(
        [api](Bytes proposal, auto respond) {
            api->propose_call(std::move(proposal), std::move(respond));
        },
        [api] { return api->registrar_calls(); });
    console_->set_cosignatures([api](Bytes body, auto respond) {
        api->add_cosignature(std::move(body), std::move(respond));
    });
    console_->set_checkpointer([api](auto respond) { api->checkpoint_now(std::move(respond)); });
    // Statements held for approval (spec v0.20), as the home's own staff.
    console_->set_approvals(
        {[api](Bytes body, auto respond) {
             api->hold_for_approval(std::move(body), std::move(respond));
         },
         [api](const protocol::Id& statement, Bytes approval, auto respond) {
             api->give_approval(statement, std::move(approval), std::move(respond));
         },
         [api](const protocol::Id& statement, auto respond) {
             api->withdraw_held(statement, std::move(respond));
         },
         [api](const protocol::Id& statement, const protocol::Id& approver, auto respond) {
             api->decline_held(statement, approver, std::move(respond));
         }});
    console_->set_node_api([api](node::http::Request request, auto respond) {
        api->handle(std::move(request), "relay", std::move(respond));
    });
    console_->set_submitter([api](Bytes body, bool submission, auto respond) {
        if (submission) {
            api->submit_submission(std::move(body), std::move(respond));
        } else {
            api->submit_statement(std::move(body), std::move(respond));
        }
    });
    return true;
}

bool DeferredApi::is_open() const {
    const std::lock_guard lock(mutex_);
    return api_ != nullptr;
}

node::LedgerApi* DeferredApi::api() const {
    const std::lock_guard lock(mutex_);
    return api_.get();
}

void DeferredApi::handle(node::http::Request request, std::string peer, Respond respond) {
    if (node::LedgerApi* api = this->api()) {
        api->handle(std::move(request), std::move(peer), std::move(respond));
        return;
    }
    if (request.path == "/console" || request.path.starts_with("/console/")) {
        console_->handle(request, std::move(respond));
        return;
    }
    if (request.path == "/healthz") {
        respond(text(200, "ok: the ledger is served once the console is set up or unlocked"));
        return;
    }
    respond(
        error(503, "unavailable", "the ledger is served once its console is set up or unlocked"));
}

void DeferredApi::tick() {
    if (node::LedgerApi* api = this->api()) {
        api->tick();
    }
}

void DeferredApi::stopping() {
    if (node::LedgerApi* api = this->api()) {
        api->stopping();
    }
}

void DeferredApi::stop() {
    if (node::LedgerApi* api = this->api()) {
        api->stop();
    }
}

} // namespace kanhe::console
