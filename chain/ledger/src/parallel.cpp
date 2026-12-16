// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

#include <algorithm>
#include <atomic>
#include <charconv>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <mutex>
#include <new>
#include <system_error>
#include <thread>
#include <vector>

#ifdef __linux__
#include <fstream>
#include <string>
#endif

#include <kanhe/ledger/parallel.hpp>

#include "cpu_limits.hpp"

namespace kanhe::ledger {

namespace {

thread_local bool inside_range = false;

#ifdef __linux__
/// A finite cgroup v2 CPU budget can be smaller than the affinity mask.
/// Include limits inherited from visible ancestors, rounding a partial CPU up.
std::size_t cgroup_limit(std::size_t limit) {
    std::ifstream groups("/proc/self/cgroup");
    std::string line;
    while (std::getline(groups, line)) {
        if (!line.starts_with("0::/")) {
            continue;
        }
        if (line.find("/../") != std::string::npos || line.ends_with("/..")) {
            break; // Outside the visible namespace.
        }
        std::string path = line.substr(3);
        while (limit > 1) {
            std::ifstream cpu("/sys/fs/cgroup" + path + "/cpu.max");
            if (std::getline(cpu, line)) {
                limit = detail::quota_limit(limit, line);
            }
            if (path.size() <= 1) {
                break;
            }
            path.resize(std::max<std::size_t>(1, path.rfind('/')));
        }
        break;
    }
    return limit;
}
#endif

std::size_t configured_threads() noexcept {
    if (const char* env = std::getenv("KANHE_THREADS"); env != nullptr && *env != '\0') {
        std::size_t value = 0;
        const auto [ptr, ec] = std::from_chars(env, env + std::strlen(env), value);
        if (ec == std::errc{} && *ptr == '\0' && value > 0) {
            return std::min<std::size_t>(value, 256);
        }
    }
    return available_cpus();
}

std::size_t detect_cpus() noexcept {
    std::size_t allowed = 0;
#ifdef __linux__
    allowed = detail::affinity_count(::sched_getaffinity);
#endif
    const auto cpus = detail::affinity_limit(std::thread::hardware_concurrency(), allowed);
#ifdef __linux__
    if (cpus > 1) {
        try {
            return cgroup_limit(cpus);
        } catch (...) {
            // Resource detection is optional.
        }
    }
#endif
    return cpus;
}

/// One caller owns the job until every helper has returned. Claim range
/// numbers, rather than offsets, so even a final partial range near SIZE_MAX
/// can never wrap the cursor.
struct Job {
    const std::function<void(std::size_t, std::size_t)>& work;
    const std::size_t count;
    const std::size_t chunk;
    const std::size_t ranges = 1 + (count - 1) / chunk;
    std::atomic<std::size_t> next{0};
    std::atomic_flag error_claimed{};
    std::exception_ptr error;

    // Under the pool mutex.
    std::size_t waiting = 0;
    std::size_t active = 0;
    std::condition_variable finished;

    Job(const std::function<void(std::size_t, std::size_t)>& fn, std::size_t n, std::size_t threads)
        : work(fn), count(n), chunk(std::max<std::size_t>(1, n / threads / 8)) {}

    void run() noexcept {
        while (true) {
            const std::size_t range = next.fetch_add(1, std::memory_order_relaxed);
            if (range >= ranges) {
                return;
            }
            const std::size_t begin = range * chunk;
            try {
                work(begin, begin + std::min(chunk, count - begin));
            } catch (...) {
                // Cancel on the cursor itself. Every later claim is out of
                // range, even if another helper was just about to claim one.
                next.store(ranges, std::memory_order_relaxed);
                // The caller waits for all active helpers under the pool mutex
                // before reading the first error.
                if (!error_claimed.test_and_set(std::memory_order_relaxed)) {
                    error = std::current_exception();
                }
                return;
            }
        }
    }
};

class Pool {
public:
    explicit Pool(std::size_t limit) : limit_(limit) {}

    /// Offer a job only to idle helpers. With no free capacity the caller
    /// can simply run it inline, even under concurrent submissions.
    bool submit(Job& job, std::size_t requested) {
        std::size_t helpers = 0;
        bool all = false;
        {
            const std::lock_guard lock(mutex_);
            const std::size_t target = reserved_ + std::min(requested, limit_ - reserved_);
            if (target > threads_.size()) {
                grow(target);
            }
            helpers = std::min(requested, threads_.size() - reserved_);
            if (helpers == 0) {
                return false;
            }
            ready_.push_back(&job);
            job.waiting = helpers;
            reserved_ += helpers;
            all = reserved_ == threads_.size();
        }
        if (all) {
            wake_.notify_all();
        } else {
            for (std::size_t i = 0; i < helpers; ++i) {
                wake_.notify_one();
            }
        }
        return true;
    }

    void finish(Job& job) {
        std::unique_lock lock(mutex_);
        withdraw(job);
        job.finished.wait(lock, [&] { return job.active == 0; });
    }

private:
    void grow(std::size_t target) {
        try {
            // One queue entry per job, at least one reservation per entry.
            // Publication cannot allocate once a worker has seen the job.
            ready_.reserve(target);
            threads_.reserve(target);
            while (threads_.size() < target) {
                threads_.emplace_back([this] { loop(); });
            }
        } catch (const std::system_error&) {
            limit_ = threads_.size();
        } catch (const std::bad_alloc&) {
            limit_ = threads_.size();
        }
    }

    /// Whoever first exhausts the ranges can release all unused reservations.
    void withdraw(Job& job) {
        if (job.waiting != 0) {
            std::erase(ready_, &job);
            reserved_ -= job.waiting;
            job.waiting = 0;
        }
    }

    void loop() {
        inside_range = true;
        std::unique_lock lock(mutex_);
        while (true) {
            wake_.wait(lock, [this] { return !ready_.empty(); });
            Job& job = *ready_.back();
            if (job.next.load(std::memory_order_relaxed) >= job.ranges) {
                withdraw(job);
                continue;
            }
            if (--job.waiting == 0) {
                ready_.pop_back();
            }
            ++job.active;
            lock.unlock();
            job.run();
            lock.lock();
            withdraw(job);
            --reserved_;
            if (--job.active == 0) {
                job.finished.notify_one();
            }
        }
    }

    std::mutex mutex_;
    std::condition_variable wake_;
    std::vector<Job*> ready_;
    std::vector<std::thread> threads_;
    std::size_t limit_;
    std::size_t reserved_ = 0; // Waiting plus active across all jobs.
};

Pool* pool() {
    // Worker threads must not outlive their pool. Static destruction order
    // cannot be relied on at exit.
    static Pool* instance = new (std::nothrow) Pool(parallelism() - 1);
    return instance;
}

} // namespace

std::size_t available_cpus() noexcept {
    static const std::size_t cpus = detect_cpus();
    return cpus;
}

std::size_t parallelism() noexcept {
    static const std::size_t threads = configured_threads();
    return threads;
}

void parallel_for(std::size_t count,
                  const std::function<void(std::size_t begin, std::size_t end)>& work,
                  std::size_t serial_below) {
    if (count == 0) {
        return;
    }
    if (inside_range) {
        work(0, count);
        return;
    }
    // Nested calls on the submitting thread also run inline, even when the
    // outer range is small or its callback throws.
    struct Scope {
        Scope() { inside_range = true; }
        ~Scope() { inside_range = false; }
    } scope;
    const auto threshold = std::max<std::size_t>(serial_below, 2);
    if (count < threshold || parallelism() == 1) {
        work(0, count);
        return;
    }
    // Budget one thread per serial-sized batch. At a threshold of two
    // (expensive pieces), each piece can occupy a thread.
    const auto helpers = std::min(parallelism() - 1, (count - 1) / (threshold - 1));
    Job job(work, count, helpers + 1);
    Pool* p = pool();
    if (p == nullptr || !p->submit(job, helpers)) {
        work(0, count);
        return;
    }
    job.run();
    p->finish(job);
    if (job.error) {
        std::rethrow_exception(job.error);
    }
}

ForRanges on_pool() {
    return [](std::size_t count, const std::function<void(std::size_t, std::size_t)>& work) {
        parallel_for(count, work);
    };
}

} // namespace kanhe::ledger
