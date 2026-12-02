#include "HotpatchHook.hpp"
#include <cstring>

std::string HotpatchHook::install(void* target, void* detour)
{
    if (m_target) return "already installed";
    if (!target || !detour) return "null target or detour";
    auto* t = static_cast<std::uint8_t*>(target);

    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(t - 5, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT
        || static_cast<std::uint8_t*>(mbi.BaseAddress) + mbi.RegionSize < t + 2)
        return "target region not committed";

    if (t[0] != 0x8B || t[1] != 0xFF) return "prologue is not 8B FF (mov edi,edi)";
    for (int i = 1; i <= 5; ++i)
        if (t[-i] != 0x90 && t[-i] != 0xCC) return "5 bytes before target are not padding";

    DWORD old = 0;
    if (!VirtualProtect(t - 5, 7, PAGE_EXECUTE_READWRITE, &old)) return "VirtualProtect failed";

    const auto rel = static_cast<std::int32_t>(
        reinterpret_cast<std::intptr_t>(detour) - reinterpret_cast<std::intptr_t>(t));
    t[-5] = 0xE9;                              // jmp rel32, relative to t (= (t-5)+5)
    std::memcpy(t - 4, &rel, sizeof rel);
    InterlockedExchange16(reinterpret_cast<volatile SHORT*>(t), static_cast<SHORT>(0xF9EB)); // EB F9: jmp t-5

    DWORD ignored = 0;
    VirtualProtect(t - 5, 7, old, &ignored);
    FlushInstructionCache(GetCurrentProcess(), t - 5, 7);
    m_target = t;
    return {};
}

void HotpatchHook::remove()
{
    if (!m_target) return;
    DWORD old = 0;
    if (VirtualProtect(m_target, 2, PAGE_EXECUTE_READWRITE, &old)) {
        InterlockedExchange16(reinterpret_cast<volatile SHORT*>(m_target), static_cast<SHORT>(0xFF8B)); // 8B FF
        DWORD ignored = 0;
        VirtualProtect(m_target, 2, old, &ignored);
        FlushInstructionCache(GetCurrentProcess(), m_target, 2);
    }
    m_target = nullptr;
}
