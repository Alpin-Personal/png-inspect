// Bounds-checked PNG chunk reader. Operates on a caller-owned byte buffer and
// never decompresses image data.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace pnginspect {

// PNG limits chunk lengths and image dimensions to 2^31 - 1.
inline constexpr std::uint32_t kMaxPngInt = 0x7FFFFFFFu;
inline constexpr std::size_t kSignatureSize = 8;
// Length, type and CRC fields: the smallest possible chunk.
inline constexpr std::size_t kChunkOverhead = 12;
// Caps report memory for files packed with tiny chunks.
inline constexpr std::size_t kDefaultMaxChunks = 100000;

struct Chunk {
    std::size_t offset = 0;  // offset of the length field
    std::uint32_t length = 0;
    std::array<std::uint8_t, 4> type{};
    std::uint32_t stored_crc = 0;
    std::uint32_t computed_crc = 0;

    bool crc_ok() const { return stored_crc == computed_crc; }
    // The type with non-letter bytes escaped, so it is safe to print.
    std::string type_name() const;
    bool is(const char (&name)[5]) const;
    bool critical() const { return (type[0] & 0x20u) == 0; }
};

struct Header {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::uint8_t bit_depth = 0;
    std::uint8_t color_type = 0;
    std::uint8_t compression = 0;
    std::uint8_t filter = 0;
    std::uint8_t interlace = 0;
};

struct Problem {
    std::size_t offset = 0;
    std::string message;
};

struct Report {
    std::vector<Chunk> chunks;  // every chunk that was read in full
    std::optional<Header> header;
    std::vector<Problem> problems;

    bool ok() const { return problems.empty(); }
};

// Never throws on malformed input (std::bad_alloc aside); defects are listed
// in Report::problems.
Report parse(std::span<const std::uint8_t> data,
             std::size_t max_chunks = kDefaultMaxChunks);

// CRC-32 as defined by the PNG specification (ISO 3309).
std::uint32_t crc32(std::span<const std::uint8_t> data);

const char* color_type_name(std::uint8_t color_type);

}  // namespace pnginspect
