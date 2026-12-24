// Dependency-free unit tests. Run with "--write-samples DIR" to emit the
// sample files used by the CLI tests and as fuzzing seeds.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "png_parser.h"

namespace {

using Bytes = std::vector<std::uint8_t>;
using pnginspect::parse;
using pnginspect::Report;

int g_checks = 0;
int g_failures = 0;

void check(bool ok, const char* expr, int line) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
    }
}
#define CHECK(expr) check((expr), #expr, __LINE__)

void put32(Bytes& out, std::uint32_t v) {
    for (int shift = 24; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>(v >> shift));
    }
}

Bytes signature() { return {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}; }

void add_chunk(Bytes& out, const std::string& type, const Bytes& body) {
    put32(out, static_cast<std::uint32_t>(body.size()));
    Bytes covered(type.begin(), type.end());
    covered.insert(covered.end(), body.begin(), body.end());
    out.insert(out.end(), covered.begin(), covered.end());
    put32(out, pnginspect::crc32(covered));
}

Bytes ihdr(std::uint32_t w = 1, std::uint32_t h = 1, std::uint8_t depth = 8,
           std::uint8_t color = 0) {
    Bytes b;
    put32(b, w);
    put32(b, h);
    b.insert(b.end(), {depth, color, 0, 0, 0});
    return b;
}

// zlib stream for one 8-bit grayscale row: filter byte 0, pixel 0.
Bytes idat() {
    return {0x78, 0x01, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01};
}

Bytes valid_png() {
    Bytes f = signature();
    add_chunk(f, "IHDR", ihdr());
    add_chunk(f, "IDAT", idat());
    add_chunk(f, "IEND", {});
    return f;
}

bool mentions(const Report& r, const std::string& text) {
    for (const auto& p : r.problems) {
        if (p.message.find(text) != std::string::npos) return true;
    }
    return false;
}

Bytes with_length(std::uint32_t length, const std::string& type = "IDAT") {
    Bytes f = signature();
    add_chunk(f, "IHDR", ihdr());
    put32(f, length);
    f.insert(f.end(), type.begin(), type.end());
    f.insert(f.end(), 8, 0);
    return f;
}

void test_valid() {
    const Report r = parse(valid_png());
    CHECK(r.ok());
    CHECK(r.chunks.size() == 3);
    CHECK(r.chunks[0].is("IHDR") && r.chunks[0].offset == 8);
    CHECK(r.chunks[1].is("IDAT") && r.chunks[1].offset == 33);
    CHECK(r.chunks[2].is("IEND") && r.chunks[2].length == 0);
    CHECK(r.chunks[2].stored_crc == 0xAE426082u);  // well-known IEND CRC
    CHECK(r.header && r.header->width == 1 && r.header->bit_depth == 8);
}

void test_crc_vector() {
    const std::string s = "123456789";
    CHECK(pnginspect::crc32(Bytes(s.begin(), s.end())) == 0xCBF43926u);
    CHECK(pnginspect::crc32({}) == 0);
}

void test_signature() {
    CHECK(mentions(parse({}), "truncated signature"));
    CHECK(mentions(parse(Bytes{'G', 'I', 'F', '8'}), "bad signature"));
    Bytes f = valid_png();
    f[0] = 0;
    CHECK(mentions(parse(f), "bad signature"));
    CHECK(parse(f).chunks.empty());
    CHECK(mentions(parse(signature()), "missing IHDR"));
}

// Every strict prefix must be rejected. Each one gets its own exactly sized
// allocation so AddressSanitizer catches any read past the end.
void test_every_truncation() {
    const Bytes full = valid_png();
    for (std::size_t n = 0; n < full.size(); ++n) {
        const Bytes cut(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(n));
        const Report r = parse(cut);
        CHECK(!r.ok());
        CHECK(r.chunks.size() < 3);
    }
}

void test_invalid_lengths() {
    for (const std::uint32_t n : {0x80000000u, 0xFFFFFFF4u, 0xFFFFFFFFu}) {
        const Report r = parse(with_length(n));
        CHECK(mentions(r, "exceeds 2^31-1"));
        CHECK(r.chunks.size() == 1);
    }
    for (const std::uint32_t n : {5u, 1000u, 0x7FFFFFFFu}) {
        const Report r = parse(with_length(n));
        CHECK(mentions(r, "truncated IDAT chunk"));
        CHECK(r.chunks.size() == 1);
    }
    // Four data bytes plus a CRC is exactly what with_length supplies.
    CHECK(parse(with_length(4)).chunks.size() == 2);
}

void test_every_single_byte_corruption() {
    const Bytes full = valid_png();
    for (std::size_t i = 0; i < full.size(); ++i) {
        for (const int mask : {0x01, 0x80, 0xFF}) {
            Bytes f = full;
            f[i] = static_cast<std::uint8_t>(f[i] ^ mask);
            CHECK(!parse(f).ok());
        }
    }
}

void test_crc_mismatch() {
    Bytes f = valid_png();
    f[33 + 8] ^= 1;  // first IDAT data byte
    const Report r = parse(f);
    CHECK(mentions(r, "CRC mismatch in IDAT"));
    CHECK(r.chunks.size() == 3);  // reading continues past a bad CRC
    CHECK(!r.chunks[1].crc_ok());
}

Report parse_with_header(const Bytes& body) {
    Bytes f = signature();
    add_chunk(f, "IHDR", body);
    add_chunk(f, "IDAT", idat());
    add_chunk(f, "IEND", {});
    return parse(f);
}

void test_header_fields() {
    CHECK(mentions(parse_with_header({}), "invalid IHDR length 0"));
    CHECK(mentions(parse_with_header(Bytes(12)), "invalid IHDR length 12"));
    CHECK(mentions(parse_with_header(Bytes(14)), "invalid IHDR length 14"));
    CHECK(mentions(parse_with_header(ihdr(0, 1)), "invalid dimensions"));
    CHECK(mentions(parse_with_header(ihdr(1, 0x80000000u)),
                   "invalid dimensions"));
    CHECK(parse_with_header(ihdr(0x7FFFFFFFu, 0x7FFFFFFFu)).ok());
    CHECK(mentions(parse_with_header(ihdr(1, 1, 4, 2)), "invalid color type"));
    CHECK(mentions(parse_with_header(ihdr(1, 1, 8, 5)), "invalid color type"));
    CHECK(mentions(parse_with_header(ihdr(1, 1, 8, 3)), "missing PLTE"));
    for (std::size_t field = 10; field < 13; ++field) {
        Bytes h = ihdr();
        h[field] = 9;
        CHECK(mentions(parse_with_header(h), "unknown"));
    }
}

void test_ordering() {
    Bytes f = signature();
    add_chunk(f, "IDAT", idat());
    add_chunk(f, "IHDR", ihdr());
    add_chunk(f, "IHDR", ihdr());
    add_chunk(f, "IDAT", idat());
    add_chunk(f, "PLTE", Bytes(4));
    const Report r = parse(f);
    CHECK(mentions(r, "first chunk is IDAT"));
    CHECK(mentions(r, "duplicate IHDR"));
    CHECK(mentions(r, "not consecutive"));
    CHECK(mentions(r, "PLTE chunk after IDAT"));
    CHECK(mentions(r, "invalid PLTE length 4"));
    CHECK(mentions(r, "missing IEND"));
}

void test_types_and_trailer() {
    Bytes f = signature();
    add_chunk(f, "IHDR", ihdr());
    add_chunk(f, "ABCD", {});
    add_chunk(f, "texT", {});
    add_chunk(f, std::string("a\x1B[m"), {});
    add_chunk(f, "IDAT", idat());
    add_chunk(f, "IEND", {1});
    f.push_back(0);
    const Report r = parse(f);
    CHECK(mentions(r, "unknown critical chunk ABCD"));
    CHECK(mentions(r, "reserved bit set in chunk type texT"));
    // Control bytes must never reach the terminal.
    CHECK(mentions(r, "invalid chunk type a\\x1B\\x5Bm"));
    CHECK(mentions(r, "IEND chunk is not empty"));
    CHECK(mentions(r, "1 bytes of trailing data"));
}

void test_chunk_limit() {
    Bytes f = signature();
    add_chunk(f, "IHDR", ihdr());
    for (int i = 0; i < 50; ++i) add_chunk(f, "tEXt", {});
    const Report r = parse(f, 10);
    CHECK(r.chunks.size() == 10);
    CHECK(mentions(r, "chunk limit of 10"));
}

bool write_file(const std::string& path, const Bytes& data) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
    out.flush();
    return static_cast<bool>(out);
}

int write_samples(const std::string& dir) {
    Bytes truncated = valid_png();
    truncated.resize(50);  // inside the IDAT data
    Bytes bad_crc = valid_png();
    bad_crc[41] ^= 1;
    const bool ok = write_file(dir + "/valid.png", valid_png()) &&
                    write_file(dir + "/truncated.png", truncated) &&
                    write_file(dir + "/bad_crc.png", bad_crc) &&
                    write_file(dir + "/bad_length.png", with_length(0xFFFFFFFFu)) &&
                    write_file(dir + "/empty.png", {});
    return ok ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::strcmp(argv[1], "--write-samples") == 0) {
        return write_samples(argv[2]);
    }
    test_valid();
    test_crc_vector();
    test_signature();
    test_every_truncation();
    test_invalid_lengths();
    test_every_single_byte_corruption();
    test_crc_mismatch();
    test_header_fields();
    test_ordering();
    test_types_and_trailer();
    test_chunk_limit();
    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
