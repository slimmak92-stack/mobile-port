#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>
#include "PacketPatch.hpp"

namespace cfg {

// Source: derived from the uploaded samp.dll (SHA-256 ed106cc3e88ee7cfa76808fb6dddef7bfa56589bf4ed9fcbaddc56d6c591aa70),
// PE header SizeOfImage.
inline constexpr std::optional<std::uint32_t> kSampImageSize = 0x330000;

// Source: derived from the same file. RVA (== file offset, .data has equal VA and raw pointer)
// of the SA-MP datagram scramble table. The 8-byte prefix is from memory of the table
// (ASSUMPTION), matched exactly once in the file. Used as a second identity check only.
inline constexpr std::uint32_t kCipherTableRva = 0xEC4D8;
inline constexpr std::array<std::uint8_t, 8> kCipherTablePrefix{0x27, 0x69, 0xFD, 0x87, 0x60, 0x7D, 0x83, 0x02};

inline constexpr bool kCaptureMode = true;
inline constexpr std::size_t kCaptureMaxPackets = 2000;
inline constexpr std::size_t kCaptureMaxBytes = 256;

// Source: UNSET. Rules need a hook ABOVE the scrambler (offset in samp.dll still missing),
// so they are inert at the ws2_32!sendto layer. Payload offsets, not RVAs.
inline const std::vector<PatchRule>& rules()
{
    static const std::vector<PatchRule> r{};
    return r;
}

} // namespace cfg
