// Two independent TLS clients read one virtual monotonic sensor. The guest
// advances the sample via SIGUSR1/SIGUSR2 only after inspecting live cgroups.
#include <uwvm2/imported/ros/scene/attachment_tls.h>
#include <uwvm2/imported/ros/scene/provider_bootstrap_receiver.h>
#ifndef UWVM_ROS_HAS_ATTACHMENT_TLS
#error The signed sensor requires the VM TLS 1.3 raw public key profile
#endif
#include <array>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <poll.h>
#include <string_view>
#include <sys/syscall.h>
#include <unistd.h>

namespace scene = uwvm2::imported::ros::scene;
namespace bootstrap = scene::provider_bootstrap;
namespace protocol = scene::drivers::protocol;
using Error = scene::drivers::error;
using Kind = protocol::kind;

static volatile std::sig_atomic_t advance_one, advance_two;

static void require(bool valid, int line) {
    if (!valid) {
        std::fprintf(stderr, "shared sensor failed at line %d\n", line);
        std::exit(1);
    }
}
#define CHECK(x) require((x), __LINE__)

static std::uint64_t now() {
    timespec t{};
    CHECK(!::clock_gettime(CLOCK_MONOTONIC, &t));
    return static_cast<std::uint64_t>(t.tv_sec) * 1000000000 + t.tv_nsec;
}

struct Sensor {
    std::uint64_t tick = now();
    const std::uint64_t source = ::getpid();
};

struct Client {
    scene::attachment_tls::channel channel;
    bootstrap::record config{};
    protocol::header message{};
    int lifetime = -1;

    void connect(int courier, bootstrap::credentials origin) {
        bootstrap::descriptors input;
        CHECK(bootstrap::receive(courier, origin, UINT64_C(5000000000), input, config)
              == bootstrap::receive_status::success);
        CHECK(config.request_bytes == 24 && config.response_bytes == 24);
        auto const& b = config.bound;
        CHECK(channel.bind(input.carrier(), {config.peer.pid, config.peer.uid, config.peer.gid},
            input.identity(), scene::attachment_tls::purpose::driver, b.deployment, b.vm,
            b.module, b.driver, b.session, b.contract, protocol::header_bytes + 24, true,
            input.clock()) == Error::success);
        lifetime = static_cast<int>(::syscall(SYS_pidfd_open, config.peer.pid, 0));
        CHECK(lifetime >= 0);
    }

    void receive(Kind expected, std::uint64_t sequence = 0) {
        std::array<std::uint8_t, protocol::header_bytes + 24> input{};
        std::size_t size{};
        for (;;) {
            CHECK(now() < config.session_until_ns);
            auto status = channel.receive(input, size);
            if (status == Error::again) { ::usleep(200); continue; }
            CHECK(status == Error::success);
            break;
        }
        scene::wire::bytes payload;
        CHECK(protocol::decode(std::span{input}.first(size), message, payload));
        CHECK(message.bound == config.bound && message.type == expected && message.sequence == sequence);
        if (expected == Kind::request) {
            auto t = now();
            CHECK(message.deadline > t && message.deadline <= config.session_until_ns
                  && message.deadline - t <= config.request_ns);
            scene::wire::reader wire{payload};
            std::uint64_t handle{}, offset{}, bytes{};
            CHECK(wire.u64(handle) && handle == 1 && wire.u64(offset) && !offset
                  && wire.u64(bytes) && bytes == 16 && wire.done());
        }
    }

    void reply(Kind kind, scene::wire::bytes payload = {}) {
        message.type = kind;
        std::array<std::uint8_t, protocol::header_bytes> header{};
        CHECK(protocol::encode(message, payload.size(), header));
        for (;;) {
            CHECK(now() < (message.deadline ? message.deadline : config.session_until_ns));
            auto status = channel.send(header, payload);
            if (status == Error::again) { ::usleep(200); continue; }
            CHECK(status == Error::success);
            return;
        }
    }

    void reading(Sensor const& sensor) {
        std::array<std::uint8_t, 24> output{};
        scene::wire::writer wire{output};
        wire.u64(16);
        wire.u64(sensor.tick);
        wire.u64(sensor.source);
        reply(Kind::result, wire.written());
        std::printf("SAMPLE peer=%llu seq=%llu source=%llu tick=%llu\n",
            static_cast<unsigned long long>(config.peer.pid), static_cast<unsigned long long>(message.sequence),
            static_cast<unsigned long long>(sensor.source), static_cast<unsigned long long>(sensor.tick));
    }

    void first(Sensor const& sensor) {
        receive(Kind::hello);
        reply(Kind::ready);
        receive(Kind::request, 1);
        reading(sensor);
        receive(Kind::request, 2);
    }

    void finish(Sensor& sensor, volatile std::sig_atomic_t const& proceed) {
        pollfd watch{lifetime, POLLIN, 0};
        while (!proceed) {
            CHECK(now() < message.deadline);
            auto n = ::poll(&watch, 1, 20);
            if (n < 0 && errno == EINTR) continue;
            CHECK(n >= 0);
            if (n > 0) {
                CHECK(watch.revents & POLLIN);
                close_session("DISCONNECTED");
                return;
            }
        }
        sensor.tick = now();
        reading(sensor);
        receive(Kind::request, 3);
        sensor.tick = now();
        reading(sensor);
        receive(Kind::release);
        close_session("RELEASED");
    }

    void close_session(char const* reason) {
        channel.close();
        CHECK(!::close(lifetime));
        std::printf("%s peer=%llu\n", reason, static_cast<unsigned long long>(config.peer.pid));
    }
};

int main(int argc, char** argv) {
    ::alarm(180);
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    CHECK(argc == 7 && std::string_view(argv[5]) == "read-only" && std::string_view(argv[6]) == "2");
    CHECK(std::signal(SIGUSR1, [](int) { advance_one = 1; }) != SIG_ERR);
    CHECK(std::signal(SIGUSR2, [](int) { advance_two = 1; }) != SIG_ERR);
    std::array<std::uint32_t, 4> fields{};
    for (std::size_t i = 0; i != fields.size(); ++i) {
        std::string_view arg{argv[i + 1]};
        auto end = arg.data() + arg.size();
        auto result = std::from_chars(arg.data(), end, fields[i]);
        CHECK(result.ec == std::errc{} && result.ptr == end);
    }
    bootstrap::credentials origin{fields[1], fields[2], fields[3]};
    Client one, two;
    one.connect(fields[0], origin);
    two.connect(fields[0], origin);
    CHECK(!::close(fields[0]));
    auto const& a = one.config;
    auto const& b = two.config;
    CHECK(a.local == b.local && a.bound.driver == b.bound.driver && a.bound.contract == b.bound.contract);
    CHECK(a.bound.deployment == b.bound.deployment && a.bound.vm != b.bound.vm && a.bound.session != b.bound.session);
    CHECK(a.peer.pid != b.peer.pid && a.peer.uid != b.peer.uid && !one.channel.same_endpoint(two.channel));
    Sensor sensor;
    one.first(sensor);
    two.first(sensor);
    std::puts("BOTH_READ_FIRST_SAMPLE");
    one.finish(sensor, advance_one);
    two.finish(sensor, advance_two);
    std::puts("SENSOR_CLOSED");
}
