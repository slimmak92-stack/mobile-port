#pragma once
#include <windows.h>
#include <cstdint>
#include <string>

// Hot-patch detour for functions starting with `mov edi,edi` and preceded by 5 padding bytes.
class HotpatchHook {
public:
    HotpatchHook() = default;
    HotpatchHook(const HotpatchHook&) = delete;
    HotpatchHook& operator=(const HotpatchHook&) = delete;
    ~HotpatchHook() { remove(); }

    // Returns empty string on success, otherwise the failure reason. Nothing is modified on failure.
    std::string install(void* target, void* detour);
    // Restores the 2 prologue bytes. The 5 padding bytes are left as a harmless jump.
    void remove();
    void* original() const { return m_target ? m_target + 2 : nullptr; }
    void release() { m_target = nullptr; }  // keep hook in place at process exit

private:
    std::uint8_t* m_target = nullptr;
};
