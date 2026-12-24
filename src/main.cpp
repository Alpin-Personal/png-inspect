#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "png_parser.h"

namespace {

constexpr std::size_t kMaxFileSize = std::size_t{256} * 1024 * 1024;

enum ExitCode { kOk = 0, kMalformed = 1, kError = 2 };

// Reads in blocks so that a special file with no usable size is still capped.
std::optional<std::vector<std::uint8_t>> read_file(const std::string& path,
                                                   std::string& error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = "cannot open file";
        return std::nullopt;
    }
    std::vector<std::uint8_t> data;
    std::vector<char> block(64 * 1024);
    while (in) {
        in.read(block.data(), static_cast<std::streamsize>(block.size()));
        const auto got = static_cast<std::size_t>(in.gcount());
        if (got > kMaxFileSize - data.size()) {
            error = "file is larger than the 256 MiB limit";
            return std::nullopt;
        }
        data.insert(data.end(), block.begin(),
                    block.begin() + static_cast<std::ptrdiff_t>(got));
    }
    if (in.bad()) {
        error = "read error";
        return std::nullopt;
    }
    return data;
}

void print_report(const pnginspect::Report& report) {
    if (report.header) {
        const auto& h = *report.header;
        std::printf("Image: %ux%u, %u-bit %s, %s\n", h.width, h.height,
                    unsigned{h.bit_depth},
                    pnginspect::color_type_name(h.color_type),
                    h.interlace == 0 ? "non-interlaced" : "interlaced");
    }
    std::printf("%10s  %-16s  %10s  %-8s  %s\n", "OFFSET", "TYPE", "LENGTH",
                "CRC", "STATUS");
    for (const auto& c : report.chunks) {
        std::printf("%10zu  %-16s  %10u  %08x  %s\n", c.offset,
                    c.type_name().c_str(), c.length, c.stored_crc,
                    c.crc_ok() ? "ok" : "BAD CRC");
    }
    std::printf("%zu chunk(s), %zu problem(s)\n", report.chunks.size(),
                report.problems.size());
    std::fflush(stdout);
    for (const auto& p : report.problems) {
        std::fprintf(stderr, "problem at offset %zu: %s\n", p.offset,
                     p.message.c_str());
    }
}

}  // namespace

int main(int argc, char** argv) {
    const std::string arg = argc == 2 ? argv[1] : "";
    if (arg == "-h" || arg == "--help") {
        std::puts("usage: png-inspect FILE\n\n"
                  "Lists the chunks of a PNG file and checks its structure.\n"
                  "Exit status: 0 well-formed, 1 malformed, 2 usage or I/O error.");
        return kOk;
    }
    if (arg.empty()) {
        std::fputs("usage: png-inspect FILE\n", stderr);
        return kError;
    }
    try {
        std::string error;
        const auto data = read_file(arg, error);
        if (!data) {
            std::fprintf(stderr, "png-inspect: %s: %s\n", arg.c_str(),
                         error.c_str());
            return kError;
        }
        const auto report = pnginspect::parse(*data);
        print_report(report);
        return report.ok() ? kOk : kMalformed;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "png-inspect: %s\n", e.what());
        return kError;
    }
}
