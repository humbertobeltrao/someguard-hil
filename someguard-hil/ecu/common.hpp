// common.hpp -- shared IDs and helpers for the SOMEGuard bench ECUs.
#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <vsomeip/vsomeip.hpp>

namespace bench {

// SOME/IP interface "VehicleState" (keep in sync with notebook/attacker.py)
constexpr vsomeip::service_t     SERVICE_ID       = 0x1234;
constexpr vsomeip::instance_t    INSTANCE_ID      = 0x5678;
constexpr vsomeip::method_t      METHOD_GET_STATE = 0x0001;   // request/response
constexpr vsomeip::event_t       EVENT_STATE      = 0x8001;   // cyclic notification
constexpr vsomeip::eventgroup_t  EVENTGROUP       = 0x0001;
constexpr vsomeip::major_version_t MAJOR          = 0x01;
constexpr vsomeip::minor_version_t MINOR          = 0x00000000;

// Request payload: 4 bytes. byte 0 = 0x00 valid request, 0xFF deliberately invalid
// (the service answers invalid requests with a legitimate SOME/IP ERROR message).
constexpr std::size_t REQUEST_LEN = 4;
constexpr vsomeip::byte_t REQ_VALID = 0x00, REQ_INVALID = 0xFF;

// Vehicle state fed by notebook/carla_feeder.py over UDP (CSV: t,speed_kmh,throttle,brake,steer).
struct VehicleState {
    double t = 0, speed = 0, throttle = 0, brake = 0, steer = 0;
};

class CarlaFeed {
public:
    explicit CarlaFeed(uint16_t port) : port_(port) {}
    ~CarlaFeed() { stop(); }

    void start() {
        running_ = true;
        th_ = std::thread([this] { loop(); });
    }
    void stop() {
        running_ = false;
        if (fd_ >= 0) { ::shutdown(fd_, SHUT_RDWR); ::close(fd_); fd_ = -1; }
        if (th_.joinable()) th_.join();
    }
    // Latest state; `fresh` is false when nothing arrived for > 1 s (synthetic fallback then).
    VehicleState get(bool& fresh) {
        std::lock_guard<std::mutex> lk(mu_);
        auto age = std::chrono::steady_clock::now() - last_rx_;
        fresh = have_ && age < std::chrono::seconds(1);
        if (fresh) return st_;
        VehicleState s;   // synthetic drive cycle: 0..60 km/h, brakes every ~30 s
        double t = std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
        double phase = std::fmod(t, 30.0);
        s.t = t;
        s.speed = phase < 20 ? 3.0 * phase : 60.0 - 6.0 * (phase - 20);
        s.throttle = phase < 20 ? 0.5 : 0.0;
        s.brake = phase < 20 ? 0.0 : 0.4;
        s.steer = 0.1 * std::sin(t / 5.0);
        return s;
    }

private:
    void loop() {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd_ < 0) { std::perror("carla feed socket"); return; }
        int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        timeval tv{0, 200000};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port_);
        a.sin_addr.s_addr = htonl(INADDR_ANY);
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) { std::perror("carla feed bind"); return; }
        char buf[256];
        while (running_) {
            ssize_t n = ::recv(fd_, buf, sizeof(buf) - 1, 0);
            if (n <= 0) continue;
            buf[n] = 0;
            VehicleState s;
            if (std::sscanf(buf, "%lf,%lf,%lf,%lf,%lf", &s.t, &s.speed, &s.throttle, &s.brake, &s.steer) == 5) {
                std::lock_guard<std::mutex> lk(mu_);
                st_ = s; have_ = true; last_rx_ = std::chrono::steady_clock::now();
            }
        }
    }

    uint16_t port_;
    int fd_ = -1;
    std::atomic<bool> running_{false};
    std::thread th_;
    std::mutex mu_;
    VehicleState st_;
    bool have_ = false;
    std::chrono::steady_clock::time_point last_rx_{};
};

inline void put_f32(std::vector<vsomeip::byte_t>& v, float f) {   // big endian
    uint32_t u;
    std::memcpy(&u, &f, 4);
    for (int s = 24; s >= 0; s -= 8) v.push_back(static_cast<vsomeip::byte_t>((u >> s) & 0xFF));
}

inline double wall_time() {
    return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
}

}  // namespace bench
