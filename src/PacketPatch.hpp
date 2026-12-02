#pragma once
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

struct PatchRule {
    std::string name;
    std::vector<std::uint8_t> match;        // bytes to find
    std::vector<std::uint8_t> mask;         // same length; 0xFF = must match, 0x00 = wildcard
    std::vector<std::uint8_t> replacement;  // same length as match
};

bool isRuleValid(const PatchRule& rule);

// Replaces the first occurrence in place. Returns true if a replacement happened.
bool applyRule(const PatchRule& rule, std::span<std::uint8_t> data);
