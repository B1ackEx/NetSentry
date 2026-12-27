#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace netsentry {

struct Options {
    int timeout_ms = 1000;
    int concurrency = 64;
    int rate = 200;  // connection attempts per second
    bool banners = false;
};

struct PortResult {
    std::uint16_t port = 0;
    std::string state;
    std::string banner;
};

struct HostResult {
    std::string ip;
    bool up = false;
    int closed = 0, filtered = 0, unreachable = 0;
    std::vector<PortResult> open_ports;
};

int parse_number(const std::string& text, int low, int high);
std::vector<std::string> parse_targets(const std::string& target);
std::vector<std::uint16_t> parse_ports(const std::string& spec);
std::vector<HostResult> scan(const std::vector<std::string>& hosts,
                             const std::vector<std::uint16_t>& ports,
                             const Options& options);
}
