# png-inspect

A small C++20 command-line tool that lists the chunks in a PNG file and checks
the file's structure. It treats every input as hostile: malformed or truncated
files produce a diagnostic, never an out-of-bounds read.

```
$ png-inspect bad_crc.png
Image: 1x1, 8-bit grayscale, non-interlaced
    OFFSET  TYPE                  LENGTH  CRC       STATUS
         8  IHDR                      13  3a7e9b55  ok
        33  IDAT                      10  73750118  BAD CRC
        55  IEND                       0  ae426082  ok
3 chunk(s), 1 problem(s)
problem at offset 33: CRC mismatch in IDAT chunk
```

The report goes to stdout and problems go to stderr.

| Exit status | Meaning |
|---|---|
| 0 | Well-formed |
| 1 | Malformed or truncated |
| 2 | Usage or I/O error |

## Build and test

Requires CMake 3.20+ and a C++20 compiler. There are no other dependencies.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## AddressSanitizer

```sh
cmake -S . -B build-asan -DENABLE_ASAN=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_COMPILER=clang++
cmake --build build-asan
ctest --test-dir build-asan --output-on-failure
```

The unit tests parse every possible truncation of a valid file, each from an
exactly sized heap allocation, so ASan reports even a one-byte over-read.

On Windows, add `-G Ninja` to use Clang. The programs also need the ASan runtime
DLL, so put LLVM's `lib\clang\<version>\lib\windows` directory on `PATH`. Do not
use the `Debug` build type there: ASan does not support the debug C runtime.

## Fuzzing

The libFuzzer target needs Clang. Beyond crashes, it checks that reported chunks
are contiguous and inside the input, and that a clean report covers every byte.

```sh
cmake -S . -B build-fuzz -DENABLE_ASAN=ON -DBUILD_FUZZER=ON \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_CXX_COMPILER=clang++
cmake --build build-fuzz
mkdir -p corpus seeds
./build-fuzz/parser_tests --write-samples seeds
./build-fuzz/parse_fuzzer -max_total_time=60 -dict=fuzz/png.dict corpus seeds
```

A failing input is saved as `crash-<hash>`. Replay it with
`./build-fuzz/parse_fuzzer crash-<hash>`.

## Security considerations

- **Lengths are untrusted.** A chunk length above the PNG limit of 2^31-1 is
  rejected. Any other length is compared with the bytes remaining rather than
  added to an offset, so the check cannot overflow, even with a 32-bit `size_t`.
- **Parsing stops when framing is lost.** After an invalid length or truncated
  chunk, the next boundary is unknown and nothing further is interpreted. A bad
  CRC does not affect framing, so it is reported and parsing continues.
- **Memory is bounded.** Files over 256 MiB are refused while being read, and at
  most 100,000 chunks are recorded. No allocation is sized from a chunk length.
- **Terminal output is escaped.** Chunk types may hold arbitrary bytes. Anything
  other than an ASCII letter is printed as `\xNN`, so a file cannot emit
  terminal control sequences.
- **Nothing is decompressed.** IDAT, zTXt, iTXt and iCCP contents are only
  checksummed, so decompression bombs have no effect.

A clean report is not proof that an image is safe for other software. The tool
does not validate compressed pixel data or the contents of ancillary chunks, and
a CRC detects accidental damage, not tampering.

## Layout

- `src/png_parser.*`: the parser, which works on an in-memory buffer
- `src/main.cpp`: file reading and output
- `tests/`: unit tests and CLI tests
- `fuzz/`: libFuzzer target and dictionary
