#include "PacketPatch.hpp"

bool isRuleValid(const PatchRule& rule)
{
    return !rule.match.empty()
        && rule.mask.size() == rule.match.size()
        && rule.replacement.size() == rule.match.size();
}

bool applyRule(const PatchRule& rule, std::span<std::uint8_t> data)
{
    if (!isRuleValid(rule) || data.size() < rule.match.size()) return false;
    const std::size_t n = rule.match.size();
    for (std::size_t i = 0; i + n <= data.size(); ++i) {
        bool hit = true;
        for (std::size_t j = 0; j < n && hit; ++j)
            hit = (data[i + j] & rule.mask[j]) == (rule.match[j] & rule.mask[j]);
        if (hit) {
            for (std::size_t j = 0; j < n; ++j) data[i + j] = rule.replacement[j];
            return true;
        }
    }
    return false;
}
