#include "scanner.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace netsentry {

int parse_number(const std::string& text, int low, int high) {
    if (text.empty() || text.size() > 5 ||
        text.find_first_not_of("0123456789") != std::string::npos)
        throw std::invalid_argument("Invalid number: " + text);
    int value = std::stoi(text);
    if (value < low || value > high)
        throw std::invalid_argument("Number out of range: " + text);
    return value;
}

// RFC 1918 ranges, plus loopback for local testing
static bool allowed(std::uint32_t a) {
    return (a >> 24) == 10 || (a >> 20) == 0xAC1 ||
           (a >> 16) == 0xC0A8 || (a >> 24) == 127;
}

std::vector<std::string> parse_targets(const std::string& target) {
    auto slash = target.find('/');
    int prefix = slash == std::string::npos
        ? 32 : parse_number(target.substr(slash + 1), 24, 32);

    in_addr address{};
    if (inet_pton(AF_INET, target.substr(0, slash).c_str(), &address) != 1)
        throw std::invalid_argument("Target must be an IPv4 address or CIDR.");

    std::uint32_t size = 1u << (32 - prefix);
    std::uint32_t base = ntohl(address.s_addr) & ~(size - 1);
    std::uint32_t first = prefix < 31 ? 1 : 0;
    std::uint32_t last = prefix < 31 ? size - 1 : size;

    std::vector<std::string> hosts;
    for (std::uint32_t i = first; i < last; ++i) {
        std::uint32_t ip = base + i;
        if (!allowed(ip))
            throw std::invalid_argument("Only private addresses are allowed.");
        in_addr out{};
        out.s_addr = htonl(ip);
        char text[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &out, text, sizeof text);
        hosts.push_back(text);
    }
    return hosts;
}

std::vector<std::uint16_t> parse_ports(const std::string& spec) {
    std::set<std::uint16_t> ports;
    std::stringstream stream(spec);
    std::string item;
    while (std::getline(stream, item, ',')) {
        auto dash = item.find('-');
        int low = parse_number(item.substr(0, dash), 1, 65535);
        int high = dash == std::string::npos
            ? low : parse_number(item.substr(dash + 1), low, 65535);
        for (int port = low; port <= high; ++port) {
            ports.insert(static_cast<std::uint16_t>(port));
            if (ports.size() > 1024)
                throw std::invalid_argument("At most 1024 ports per scan.");
        }
    }
    if (ports.empty()) throw std::invalid_argument("No ports given.");
    return {ports.begin(), ports.end()};
}

static PortResult probe(const std::string& ip, std::uint16_t port,
                        const Options& options) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return {port, "unreachable", ""};

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &address.sin_addr);

    int error = 0;
    if (connect(fd, reinterpret_cast<sockaddr*>(&address),
                sizeof address) != 0) {
        error = errno;
        if (error == EINPROGRESS) {
            pollfd waiting{fd, POLLOUT, 0};
            int ready = poll(&waiting, 1, options.timeout_ms);
            if (ready == 0) error = ETIMEDOUT;
            else if (ready < 0) error = errno;
            else {
                socklen_t length = sizeof error;
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length);
            }
        }
    }

    PortResult result{port, "unreachable", ""};
    if (error == 0) result.state = "open";
    else if (error == ECONNREFUSED) result.state = "closed";
    else if (error == ETIMEDOUT) result.state = "filtered";

    // Passive: read what the service announces, send nothing
    if (result.state == "open" && options.banners) {
        pollfd waiting{fd, POLLIN, 0};
        if (poll(&waiting, 1, options.timeout_ms) > 0) {
            char buffer[200];
            ssize_t count = recv(fd, buffer, sizeof buffer, 0);
            for (ssize_t i = 0; i < count; ++i)
                result.banner += (buffer[i] >= 32 && buffer[i] <= 126)
                    ? buffer[i] : ' ';
            auto end = result.banner.find_last_not_of(' ');
            result.banner.erase(end == std::string::npos ? 0 : end + 1);
        }
    }
    close(fd);
    return result;
}

std::vector<HostResult> scan(const std::vector<std::string>& hosts,
                             const std::vector<std::uint16_t>& ports,
                             const Options& options) {
    std::size_t total = hosts.size() * ports.size();
    if (total > 5000)
        throw std::invalid_argument("Scan too large: hosts x ports > 5000.");

    std::vector<PortResult> results(total);
    std::atomic<std::size_t> next{0};
    auto start = std::chrono::steady_clock::now();

    auto worker = [&] {
        for (std::size_t i = next++; i < total; i = next++) {
            std::this_thread::sleep_until(
                start + std::chrono::microseconds(i * 1000000 / options.rate));
            results[i] = probe(hosts[i / ports.size()],
                               ports[i % ports.size()], options);
        }
    };

    std::vector<std::thread> threads;
    std::size_t count = std::min<std::size_t>(options.concurrency, total);
    for (std::size_t i = 0; i < count; ++i) threads.emplace_back(worker);
    for (auto& thread : threads) thread.join();

    std::vector<HostResult> report;
    for (std::size_t h = 0; h < hosts.size(); ++h) {
        HostResult host;
        host.ip = hosts[h];
        for (std::size_t p = 0; p < ports.size(); ++p) {
            const PortResult& r = results[h * ports.size() + p];
            if (r.state == "open") host.open_ports.push_back(r);
            else if (r.state == "closed") ++host.closed;
            else if (r.state == "filtered") ++host.filtered;
            else ++host.unreachable;
        }
        host.up = !host.open_ports.empty() || host.closed > 0;
        report.push_back(host);
    }
    return report;
}
}
