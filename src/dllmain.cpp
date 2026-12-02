#include <winsock2.h>
#include <windows.h>
#include <intrin.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include "Config.hpp"
#include "HotpatchHook.hpp"
#include "Log.hpp"
#include "PacketPatch.hpp"

namespace {

using SendToFn = int(WSAAPI*)(SOCKET, const char*, int, int, const sockaddr*, int);

HotpatchHook g_hook;
SendToFn g_origSendTo = nullptr;
std::uintptr_t g_sampBase = 0;
std::uint32_t g_sampSize = 0;
std::atomic<std::size_t> g_captured{0};

std::string hexDump(const std::uint8_t* p, std::size_t n)
{
    std::string s;
    char b[4];
    for (std::size_t i = 0; i < n; ++i) { std::snprintf(b, sizeof b, "%02X ", p[i]); s += b; }
    return s;
}

int WSAAPI hkSendTo(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int tolen)
{
    const auto ret = reinterpret_cast<std::uintptr_t>(_ReturnAddress());
    const bool fromSamp = ret >= g_sampBase && ret - g_sampBase < g_sampSize;
    if (!fromSamp || !buf || len <= 0) return g_origSendTo(s, buf, len, flags, to, tolen);

    std::vector<std::uint8_t> copy(reinterpret_cast<const std::uint8_t*>(buf),
                                   reinterpret_cast<const std::uint8_t*>(buf) + len);
    bool changed = false;
    for (const auto& rule : cfg::rules())
        if (applyRule(rule, copy)) changed = true;

    if constexpr (cfg::kCaptureMode) {
        if (g_captured.fetch_add(1) < cfg::kCaptureMaxPackets) {
            const std::size_t n = copy.size() < cfg::kCaptureMaxBytes ? copy.size() : cfg::kCaptureMaxBytes;
            logLine("sendto len=" + std::to_string(len) + (changed ? " [patched] " : " ") + hexDump(copy.data(), n));
        }
    }
    return g_origSendTo(s, reinterpret_cast<const char*>(copy.data()), len, flags, to, tolen);
}

DWORD WINAPI initThread(LPVOID)
{
    HMODULE samp = nullptr;
    for (int i = 0; i < 600 && !(samp = GetModuleHandleW(L"samp.dll")); ++i) Sleep(100);
    if (!samp) { logLine("FAIL: samp.dll not loaded within 60 s; feature disabled"); return 1; }

    auto* base = reinterpret_cast<std::uint8_t*>(samp);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { logLine("FAIL: bad DOS header"); return 1; }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) { logLine("FAIL: bad NT header"); return 1; }
    const std::uint32_t size = nt->OptionalHeader.SizeOfImage;
    char b[32];
    std::snprintf(b, sizeof b, "0x%X", size);
    logLine(std::string("samp.dll SizeOfImage=") + b);

    if (!cfg::kSampImageSize) { logLine("WARN: kSampImageSize unset; build identity NOT verified"); }
    else if (*cfg::kSampImageSize != size) { logLine("FAIL: samp.dll build mismatch; hook not installed"); return 1; }

    constexpr std::uint32_t n = static_cast<std::uint32_t>(cfg::kCipherTablePrefix.size());
    if (cfg::kCipherTableRva > size || n > size - cfg::kCipherTableRva
        || std::memcmp(base + cfg::kCipherTableRva, cfg::kCipherTablePrefix.data(), n) != 0) {
        logLine("FAIL: scramble table prefix not at configured RVA; hook not installed");
        return 1;
    }

    HMODULE ws = nullptr;
    for (int i = 0; i < 600 && !(ws = GetModuleHandleW(L"ws2_32.dll")); ++i) Sleep(100);
    FARPROC target = ws ? GetProcAddress(ws, "sendto") : nullptr;
    if (!target) { logLine("FAIL: ws2_32!sendto not resolvable; hook not installed"); return 1; }

    g_sampBase = reinterpret_cast<std::uintptr_t>(samp);
    g_sampSize = size;
    const std::string err = g_hook.install(reinterpret_cast<void*>(target), reinterpret_cast<void*>(&hkSendTo));
    if (!err.empty()) { logLine("FAIL: hook not installed: " + err); return 1; }
    g_origSendTo = reinterpret_cast<SendToFn>(g_hook.original());
    logLine("ws2_32!sendto hot-patch hook installed (capture only; payloads are expected to be scrambled)");
    return 0;
}

} // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        HMODULE pinned = nullptr;  // stay loaded: the hook may be reachable from game threads
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                           reinterpret_cast<LPCWSTR>(&DllMain), &pinned);
        logInit(module);
        if (HANDLE h = CreateThread(nullptr, 0, initThread, nullptr, 0, nullptr)) CloseHandle(h);
    } else if (reason == DLL_PROCESS_DETACH && reserved != nullptr) {
        g_hook.release();
    }
    return TRUE;
}
