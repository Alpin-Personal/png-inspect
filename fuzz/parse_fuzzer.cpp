#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "png_parser.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                      std::size_t size) {
    const auto report = pnginspect::parse({data, size});

    // Chunks must tile the input: contiguous, in order and inside the buffer.
    std::size_t expected = pnginspect::kSignatureSize;
    for (const auto& chunk : report.chunks) {
        if (chunk.offset != expected) std::abort();
        expected += pnginspect::kChunkOverhead + chunk.length;
        if (expected > size) std::abort();
        if (chunk.type_name().size() < 4) std::abort();
    }
    // A clean report must account for every byte.
    if (report.ok() && (expected != size || !report.header)) std::abort();
    return 0;
}
