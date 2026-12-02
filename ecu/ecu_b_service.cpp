// ecu_b_service.cpp -- ECU B: offers the VehicleState service.
//
//  * method 0x0001 GetState     -> RESPONSE with 16-byte state; ERROR (E_NOT_OK) for invalid requests
//  * event  0x8001 State        -> NOTIFICATION every --period-ms (eventgroup 0x0001)
//  * Missing Response attack    -> "compromised mode": while the file /tmp/someguard_drop exists, a fraction
//                                  of responses (the probability written in the file, e.g. 0.3) is not sent.
//                                  Every dropped request is logged (JSON lines) for ground-truth labels.
//
// Run:  VSOMEIP_CONFIGURATION=~/someguard_bench/ecu/config/ecu_b.json ./ecu_b_service [--period-ms 100]
//       Start/stop the attack from another shell:  echo 0.3 > /tmp/someguard_drop   /   rm /tmp/someguard_drop

#include <csignal>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <sys/stat.h>

#include "common.hpp"

using namespace bench;

static std::atomic<bool> g_stop{false};
static void on_signal(int) { g_stop = true; }

class Service {
public:
    Service(int period_ms, std::string log_path)
        : app_(vsomeip::runtime::get()->create_application("ecu-b-service")),
          period_ms_(period_ms), log_path_(std::move(log_path)), feed_(5005), rng_(std::random_device{}()) {}

    bool init() {
        if (!app_->init()) { std::cerr << "vsomeip init failed (check VSOMEIP_CONFIGURATION)\n"; return false; }
        app_->register_state_handler([this](vsomeip::state_type_e s) {
            if (s == vsomeip::state_type_e::ST_REGISTERED) {
                app_->offer_service(SERVICE_ID, INSTANCE_ID, MAJOR, MINOR);
                offered_ = true;
                std::cout << "[ecu-b] offering service 0x1234.0x5678\n";
            }
        });
        app_->register_message_handler(SERVICE_ID, INSTANCE_ID, METHOD_GET_STATE,
                                       [this](const std::shared_ptr<vsomeip::message>& m) { on_request(m); });
        std::set<vsomeip::eventgroup_t> groups{EVENTGROUP};
        app_->offer_event(SERVICE_ID, INSTANCE_ID, EVENT_STATE, groups, vsomeip::event_type_e::ET_EVENT,
                          std::chrono::milliseconds::zero(), false, true, nullptr,
                          vsomeip::reliability_type_e::RT_UNRELIABLE);
        return true;
    }

    void run() {
        feed_.start();
        std::thread app_thread([this] { app_->start(); });
        std::thread notifier([this] { notify_loop(); });
        auto last_report = std::chrono::steady_clock::now();
        while (!g_stop) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            if (std::chrono::steady_clock::now() - last_report > std::chrono::seconds(10)) {
                last_report = std::chrono::steady_clock::now();
                std::cout << "[ecu-b] requests=" << n_req_ << " responses=" << n_resp_ << " errors=" << n_err_
                          << " dropped=" << n_drop_ << " notifications=" << n_notif_
                          << (carla_fresh_ ? " (CARLA live)" : " (synthetic state)") << std::endl;
            }
        }
        running_ = false;
        notifier.join();
        app_->stop_offer_service(SERVICE_ID, INSTANCE_ID, MAJOR, MINOR);
        app_->clear_all_handler();
        app_->stop();
        app_thread.join();
        feed_.stop();
    }

private:
    // Probability from /tmp/someguard_drop, or 0 when the file does not exist.
    double drop_probability() {
        struct stat sb;
        if (::stat("/tmp/someguard_drop", &sb) != 0) return 0.0;
        std::ifstream f("/tmp/someguard_drop");
        double p = 1.0;
        if (!(f >> p)) p = 1.0;
        return std::min(1.0, std::max(0.0, p));
    }

    void log_drop(const std::shared_ptr<vsomeip::message>& m) {
        std::ofstream f(log_path_, std::ios::app);
        char line[256];
        std::snprintf(line, sizeof(line),
                      "{\"t\": %.6f, \"attack\": \"missing_response\", \"service\": %u, \"method\": %u, "
                      "\"client\": %u, \"session\": %u, \"msg_type\": 0}\n",
                      wall_time(), m->get_service(), m->get_method(), m->get_client(), m->get_session());
        f << line;
    }

    void on_request(const std::shared_ptr<vsomeip::message>& m) {
        ++n_req_;
        auto pl = m->get_payload();
        bool invalid = pl && pl->get_length() > 0 && pl->get_data()[0] == REQ_INVALID;

        double p = drop_probability();
        if (p > 0.0 && std::uniform_real_distribution<double>(0, 1)(rng_) < p) {   // Missing Response
            ++n_drop_;
            log_drop(m);
            return;
        }

        auto resp = vsomeip::runtime::get()->create_response(m);
        if (invalid) {   // legitimate SOME/IP error response (header copied, type ERROR, E_NOT_OK)
            resp->set_message_type(vsomeip::message_type_e::MT_ERROR);
            resp->set_return_code(vsomeip::return_code_e::E_NOT_OK);
            ++n_err_;
        } else {
            bool fresh;
            VehicleState s = feed_.get(fresh);
            std::vector<vsomeip::byte_t> d;
            put_f32(d, static_cast<float>(s.speed));
            put_f32(d, static_cast<float>(s.throttle));
            put_f32(d, static_cast<float>(s.brake));
            put_f32(d, static_cast<float>(s.steer));
            auto out = vsomeip::runtime::get()->create_payload();
            out->set_data(d);
            resp->set_payload(out);
            ++n_resp_;
        }
        app_->send(resp);
    }

    void notify_loop() {
        std::uniform_int_distribution<int> jitter(-period_ms_ / 10, period_ms_ / 10);
        while (running_) {
            std::this_thread::sleep_for(std::chrono::milliseconds(period_ms_ + jitter(rng_)));
            if (!offered_) continue;
            bool fresh;
            VehicleState s = feed_.get(fresh);
            carla_fresh_ = fresh;
            std::vector<vsomeip::byte_t> d;
            put_f32(d, static_cast<float>(s.speed));
            put_f32(d, static_cast<float>(s.brake));
            auto out = vsomeip::runtime::get()->create_payload();
            out->set_data(d);
            app_->notify(SERVICE_ID, INSTANCE_ID, EVENT_STATE, out);
            ++n_notif_;
        }
    }

    std::shared_ptr<vsomeip::application> app_;
    int period_ms_;
    std::string log_path_;
    CarlaFeed feed_;
    std::mt19937 rng_;
    std::atomic<bool> offered_{false}, running_{true}, carla_fresh_{false};
    std::atomic<uint64_t> n_req_{0}, n_resp_{0}, n_err_{0}, n_drop_{0}, n_notif_{0};
};

int main(int argc, char** argv) {
    int period_ms = 100;
    std::string log_path = std::string(std::getenv("HOME") ? std::getenv("HOME") : ".") + "/someguard_logs/missing_response.jsonl";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--period-ms" && i + 1 < argc) period_ms = std::max(10, std::atoi(argv[++i]));
        else if (a == "--log" && i + 1 < argc) log_path = argv[++i];
        else { std::cerr << "usage: ecu_b_service [--period-ms 100] [--log path]\n"; return 1; }
    }
    ::mkdir((std::string(std::getenv("HOME") ? std::getenv("HOME") : ".") + "/someguard_logs").c_str(), 0755);

    Service svc(period_ms, log_path);
    if (!svc.init()) return 1;
    std::signal(SIGINT, on_signal);    // installed after init so it is not replaced
    std::signal(SIGTERM, on_signal);
    svc.run();
    return 0;
}
