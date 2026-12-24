#include "png_parser.h"

#include <algorithm>
#include <cstdio>
#include <utility>

namespace pnginspect {
namespace {

constexpr std::array<std::uint8_t, kSignatureSize> kSignature = {
    0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};

constexpr std::array<std::uint32_t, 256> make_crc_table() {
    std::array<std::uint32_t, 256> table{};
    for (std::uint32_t n = 0; n < 256; ++n) {
        std::uint32_t c = n;
        for (int k = 0; k < 8; ++k) {
            c = (c & 1u) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        }
        table[n] = c;
    }
    return table;
}

constexpr auto kCrcTable = make_crc_table();

bool is_letter(std::uint8_t b) {
    return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
}

// Precondition: bytes.size() >= 4.
std::uint32_t read_be32(std::span<const std::uint8_t> bytes) {
    return (std::uint32_t{bytes[0]} << 24) | (std::uint32_t{bytes[1]} << 16) |
           (std::uint32_t{bytes[2]} << 8) | std::uint32_t{bytes[3]};
}

bool valid_depth_for_color(std::uint8_t color, std::uint8_t depth) {
    switch (color) {
        case 0:
            return depth == 1 || depth == 2 || depth == 4 || depth == 8 ||
                   depth == 16;
        case 3:
            return depth == 1 || depth == 2 || depth == 4 || depth == 8;
        case 2:
        case 4:
        case 6:
            return depth == 8 || depth == 16;
        default:
            return false;
    }
}

class Parser {
public:
    Parser(std::span<const std::uint8_t> data, std::size_t max_chunks)
        : data_(data), max_chunks_(max_chunks) {}

    Report run() {
        if (!check_signature()) return std::move(report_);
        std::size_t pos = kSignatureSize;
        while (pos < data_.size() && !seen_iend_) {
            if (report_.chunks.size() >= max_chunks_) {
                problem(pos, "chunk limit of " + std::to_string(max_chunks_) +
                                 " reached; remaining data not read");
                return std::move(report_);
            }
            if (!read_chunk(pos)) return std::move(report_);
        }
        finish(pos);
        return std::move(report_);
    }

private:
    void problem(std::size_t offset, std::string message) {
        report_.problems.push_back({offset, std::move(message)});
    }

    bool check_signature() {
        const std::size_t n = std::min(data_.size(), kSignatureSize);
        if (!std::equal(data_.begin(), data_.begin() + n, kSignature.begin())) {
            problem(0, "not a PNG file: bad signature");
            return false;
        }
        if (n < kSignatureSize) {
            problem(n, "truncated signature");
            return false;
        }
        return true;
    }

    // Reads one chunk at pos and advances pos past it. Returns false when the
    // next chunk boundary cannot be trusted.
    bool read_chunk(std::size_t& pos) {
        // pos <= data_.size() always holds, so this cannot wrap.
        const std::size_t remaining = data_.size() - pos;
        if (remaining < kChunkOverhead) {
            problem(pos, "truncated chunk: " + std::to_string(remaining) +
                             " bytes left, at least 12 needed");
            return false;
        }

        Chunk chunk;
        chunk.offset = pos;
        chunk.length = read_be32(data_.subspan(pos, 4));
        std::copy_n(data_.begin() + pos + 4, 4, chunk.type.begin());

        if (chunk.length > kMaxPngInt) {
            problem(pos, "invalid length " + std::to_string(chunk.length) +
                             " in " + chunk.type_name() +
                             " chunk: exceeds 2^31-1");
            return false;
        }
        // Compare against what is left instead of computing an end offset,
        // which could wrap where size_t is 32 bits.
        const std::size_t available = remaining - kChunkOverhead;
        if (chunk.length > available) {
            problem(pos, "truncated " + chunk.type_name() + " chunk: length " +
                             std::to_string(chunk.length) + " but only " +
                             std::to_string(available) +
                             " data bytes available");
            return false;
        }

        const std::size_t length = chunk.length;
        chunk.stored_crc = read_be32(data_.subspan(pos + 8 + length, 4));
        chunk.computed_crc = crc32(data_.subspan(pos + 4, 4 + length));

        validate(chunk, data_.subspan(pos + 8, length));
        report_.chunks.push_back(chunk);
        pos += kChunkOverhead + length;
        return true;
    }

    void validate(const Chunk& chunk, std::span<const std::uint8_t> body) {
        const std::string name = chunk.type_name();
        if (!std::all_of(chunk.type.begin(), chunk.type.end(), is_letter)) {
            problem(chunk.offset, "invalid chunk type " + name);
        } else if (chunk.type[2] & 0x20u) {
            problem(chunk.offset, "reserved bit set in chunk type " + name);
        }
        if (!chunk.crc_ok()) {
            problem(chunk.offset, "CRC mismatch in " + name + " chunk");
        }
        if (report_.chunks.empty() && !chunk.is("IHDR")) {
            problem(chunk.offset, "first chunk is " + name + ", not IHDR");
        }

        if (chunk.is("IHDR")) {
            if (seen_ihdr_) problem(chunk.offset, "duplicate IHDR chunk");
            seen_ihdr_ = true;
            read_header(chunk, body);
        } else if (chunk.is("PLTE")) {
            if (seen_plte_) problem(chunk.offset, "duplicate PLTE chunk");
            if (seen_idat_) problem(chunk.offset, "PLTE chunk after IDAT");
            if (body.empty() || body.size() % 3 != 0 || body.size() > 768) {
                problem(chunk.offset, "invalid PLTE length " +
                                          std::to_string(body.size()));
            }
            seen_plte_ = true;
        } else if (chunk.is("IDAT")) {
            if (seen_idat_ && !report_.chunks.back().is("IDAT")) {
                problem(chunk.offset, "IDAT chunks are not consecutive");
            }
            seen_idat_ = true;
        } else if (chunk.is("IEND")) {
            if (!body.empty()) problem(chunk.offset, "IEND chunk is not empty");
            seen_iend_ = true;
        } else if (chunk.critical()) {
            problem(chunk.offset, "unknown critical chunk " + name);
        }
    }

    void read_header(const Chunk& chunk, std::span<const std::uint8_t> body) {
        if (body.size() != 13) {
            problem(chunk.offset, "invalid IHDR length " +
                                      std::to_string(body.size()) +
                                      ", expected 13");
            return;
        }
        if (report_.header) return;  // keep the first header

        Header h;
        h.width = read_be32(body.subspan(0, 4));
        h.height = read_be32(body.subspan(4, 4));
        h.bit_depth = body[8];
        h.color_type = body[9];
        h.compression = body[10];
        h.filter = body[11];
        h.interlace = body[12];
        report_.header = h;

        if (h.width == 0 || h.width > kMaxPngInt || h.height == 0 ||
            h.height > kMaxPngInt) {
            problem(chunk.offset, "invalid dimensions " +
                                      std::to_string(h.width) + "x" +
                                      std::to_string(h.height));
        }
        if (!valid_depth_for_color(h.color_type, h.bit_depth)) {
            problem(chunk.offset,
                    "invalid color type " + std::to_string(h.color_type) +
                        " with bit depth " + std::to_string(h.bit_depth));
        }
        if (h.compression != 0) {
            problem(chunk.offset, "unknown compression method " +
                                      std::to_string(h.compression));
        }
        if (h.filter != 0) {
            problem(chunk.offset,
                    "unknown filter method " + std::to_string(h.filter));
        }
        if (h.interlace > 1) {
            problem(chunk.offset,
                    "unknown interlace method " + std::to_string(h.interlace));
        }
    }

    void finish(std::size_t pos) {
        if (!seen_ihdr_) problem(pos, "missing IHDR chunk");
        if (!seen_idat_) problem(pos, "missing IDAT chunk");
        if (!seen_iend_) problem(pos, "missing IEND chunk");
        if (report_.header && report_.header->color_type == 3 && !seen_plte_) {
            problem(pos, "missing PLTE chunk for indexed-color image");
        }
        if (seen_iend_ && pos < data_.size()) {
            problem(pos, std::to_string(data_.size() - pos) +
                             " bytes of trailing data after IEND");
        }
    }

    std::span<const std::uint8_t> data_;
    std::size_t max_chunks_;
    Report report_;
    bool seen_ihdr_ = false;
    bool seen_plte_ = false;
    bool seen_idat_ = false;
    bool seen_iend_ = false;
};

}  // namespace

std::string Chunk::type_name() const {
    std::string out;
    for (const std::uint8_t b : type) {
        if (is_letter(b)) {
            out += static_cast<char>(b);
        } else {
            char buf[5];
            std::snprintf(buf, sizeof buf, "\\x%02X", static_cast<unsigned>(b));
            out += buf;
        }
    }
    return out;
}

bool Chunk::is(const char (&name)[5]) const {
    return std::equal(type.begin(), type.end(), name, [](std::uint8_t a, char b) {
        return a == static_cast<std::uint8_t>(b);
    });
}

std::uint32_t crc32(std::span<const std::uint8_t> data) {
    std::uint32_t c = 0xFFFFFFFFu;
    for (const std::uint8_t b : data) {
        c = kCrcTable[(c ^ b) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

const char* color_type_name(std::uint8_t color_type) {
    switch (color_type) {
        case 0: return "grayscale";
        case 2: return "truecolor";
        case 3: return "indexed";
        case 4: return "grayscale+alpha";
        case 6: return "truecolor+alpha";
        default: return "unknown";
    }
}

Report parse(std::span<const std::uint8_t> data, std::size_t max_chunks) {
    return Parser(data, max_chunks).run();
}

}  // namespace pnginspect
