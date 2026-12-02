// ecu_a_client.cpp -- ECU A: uses the VehicleState service of ECU B.
//
//  * subscribes to event 0x8001 (eventgroup 0x0001)
//  * calls method 0x0001 periodically; the period follows the CARLA scenario
//    (--period-ms normally, --brake-period-ms while the vehicle is braking), +-20 % jitter
//  * --invalid-rate: fraction of requests sent with an invalid payload, so ECU B answers with
//    legitimate SOME/IP ERROR messages (needed as normal background for Error-on-Error)
//
// Run:  VSOMEIP_CONFIGURATION=~/someguard_bench/ecu/config/ecu_a.json ./ecu_a_client

#include <csignal>
#include <iostream>
#include <random>

#include "common.hpp"

using namespace bench;

static std::atomic<bool> g_stop{false};
static void on_signal(int) { g_stop = true; }

class Client {
public:
    Client(int period_ms, int brake_period_ms, double invalid_rate)
        : app_(vsomeip::runtime::get()->create_application("ecu-a-client")),
          period_ms_(period_ms), brake_period_ms_(brake_period_ms), invalid_rate_(invalid_rate),
          feed_(5005), rng_(std::random_device{}()) {}

    bool init() {
        if (!app_->init()) { std::cerr << "vsomeip init failed (check VSOMEIP_CONFIGURATION)\n"; return false; }
        app_->register_state_handler([this](vsomeip::state_type_e s) {
            if (s == vsomeip::state_type_e::ST_REGISTERED)
                app_->request_service(SERVICE_ID, INSTANCE_ID, MAJOR, MINOR);
        });
        app_->register_availability_handler(SERVICE_ID, INSTANCE_ID,
            [this](vsomeip::service_t, vsomeip::instance_t, bool avail) {
                if (avail && !available_) {
                    std::set<vsomeip::eventgroup_t> groups{EVENTGROUP};
                    app_->request_event(SERVICE_ID, INSTANCE_ID, EVENT_STATE, groups,
                                        vsomeip::event_type_e::ET_EVENT, vsomeip::reliability_type_e::RT_UNRELIABLE);
                    app_->subscribe(SERVICE_ID, INSTANCE_ID, EVENTGROUP, MAJOR);
                }
                available_ = avail;
                std::cout << "[ecu-a] service 0x1234.0x5678 " << (avail ? "available" : "NOT available") << std::endl;
            }, MAJOR, MINOR);
        app_->register_message_handler(SERVICE_ID, INSTANCE_ID, vsomeip::ANY_METHOD,
                                       [this](const std::shared_ptr<vsomeip::message>& m) { on_message(m); });
        return true;
    }

    void run() {
        feed_.start();
        std::thread app_thread([this] { app_->start(); });
        std::thread sender([this] { send_loop(); });
        auto last_report = std::chrono::steady_clock::now();
        while (!g_stop) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            if (std::chrono::steady_clock::now() - last_report > std::chrono::seconds(10)) {
                last_report = std::chrono::steady_clock::now();
                std::cout << "[ecu-a] sent=" << n_sent_ << " (invalid " << n_invalid_ << ") responses=" << n_resp_
                          << " errors=" << n_err_ << " notifications=" << n_notif_ << std::endl;
            }
        }
        running_ = false;
        sender.join();
        app_->unsubscribe(SERVICE_ID, INSTANCE_ID, EVENTGROUP);
        app_->release_service(SERVICE_ID, INSTANCE_ID);
        app_->clear_all_handler();
        app_->stop();
        app_thread.join();
        feed_.stop();
    }

private:
    void on_message(const std::shared_ptr<vsomeip::message>& m) {
        switch (m->get_message_type()) {
            case vsomeip::message_type_e::MT_NOTIFICATION: ++n_notif_; break;
            case vsomeip::message_type_e::MT_RESPONSE:     ++n_resp_;  break;
            case vsomeip::message_type_e::MT_ERROR:        ++n_err_;   break;
            default: break;
        }
    }

    void send_loop() {
        std::uniform_real_distribution<double> u(0.0, 1.0);
        while (running_) {
            bool fresh;
            VehicleState s = feed_.get(fresh);
            int base = s.brake > 0.1 ? brake_period_ms_ : period_ms_;    // diagnostic burst while braking
            int wait = static_cast<int>(base * (0.8 + 0.4 * u(rng_)));
            std::this_thread::sleep_for(std::chrono::milliseconds(wait));
            if (!available_) continue;

            bool invalid = u(rng_) < invalid_rate_;
            auto rq = vsomeip::runtime::get()->create_request(false);   // UDP
            rq->set_service(SERVICE_ID);
            rq->set_instance(INSTANCE_ID);
            rq->set_method(METHOD_GET_STATE);
            rq->set_interface_version(MAJOR);
            std::vector<vsomeip::byte_t> d(REQUEST_LEN, 0x00);
            d[0] = invalid ? REQ_INVALID : REQ_VALID;
            auto pl = vsomeip::runtime::get()->create_payload();
            pl->set_data(d);
            rq->set_payload(pl);
            app_->send(rq);
            ++n_sent_;
            if (invalid) ++n_invalid_;
        }
    }

    std::shared_ptr<vsomeip::application> app_;
    int period_ms_, brake_period_ms_;
    double invalid_rate_;
    CarlaFeed feed_;
    std::mt19937 rng_;
    std::atomic<bool> available_{false}, running_{true};
    std::atomic<uint64_t> n_sent_{0}, n_invalid_{0}, n_resp_{0}, n_err_{0}, n_notif_{0};
};

int main(int argc, char** argv) {
    int period_ms = 250, brake_period_ms = 100;
    double invalid_rate = 0.03;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--period-ms" && i + 1 < argc) period_ms = std::max(10, std::atoi(argv[++i]));
        else if (a == "--brake-period-ms" && i + 1 < argc) brake_period_ms = std::max(10, std::atoi(argv[++i]));
        else if (a == "--invalid-rate" && i + 1 < argc) invalid_rate = std::atof(argv[++i]);
        else {
            std::cerr << "usage: ecu_a_client [--period-ms 250] [--brake-period-ms 100] [--invalid-rate 0.03]\n";
            return 1;
        }
    }
    Client c(period_ms, brake_period_ms, invalid_rate);
    if (!c.init()) return 1;
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);
    c.run();
    return 0;
}
