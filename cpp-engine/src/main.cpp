#include "scanner.hpp"

#include <iostream>
#include <stdexcept>

static std::string escape(const std::string& text) {
    std::string out;
    for (char c : text) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    return out;
}

int main(int argc, char** argv) {
    try {
        std::string target, ports;
        netsentry::Options options;
        for (int i = 1; i < argc; ++i) {
            std::string flag = argv[i];
            if (flag == "--banners") { options.banners = true; continue; }
            if (i + 1 >= argc)
                throw std::invalid_argument("Missing value for " + flag);
            std::string value = argv[++i];
            if (flag == "--target") target = value;
            else if (flag == "--ports") ports = value;
            else if (flag == "--timeout-ms")
                options.timeout_ms = netsentry::parse_number(value, 100, 5000);
            else if (flag == "--concurrency")
                options.concurrency = netsentry::parse_number(value, 1, 128);
            else if (flag == "--rate")
                options.rate = netsentry::parse_number(value, 1, 500);
            else throw std::invalid_argument("Unknown option " + flag);
        }

        auto report = netsentry::scan(netsentry::parse_targets(target),
                                      netsentry::parse_ports(ports), options);

        std::cout << "{\"hosts\":[";
        for (std::size_t h = 0; h < report.size(); ++h) {
            const auto& host = report[h];
            std::cout << (h ? "," : "") << "{\"ip\":\"" << host.ip
                      << "\",\"up\":" << (host.up ? "true" : "false")
                      << ",\"closed\":" << host.closed
                      << ",\"filtered\":" << host.filtered
                      << ",\"unreachable\":" << host.unreachable
                      << ",\"open_ports\":[";
            for (std::size_t p = 0; p < host.open_ports.size(); ++p) {
                const auto& port = host.open_ports[p];
                std::cout << (p ? "," : "") << "{\"port\":" << port.port
                          << ",\"banner\":\"" << escape(port.banner) << "\"}";
            }
            std::cout << "]}";
        }
        std::cout << "]}\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 2;
    }
}
