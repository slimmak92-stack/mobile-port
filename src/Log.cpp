#include "Log.hpp"
#include <windows.h>
#include <fstream>
#include <mutex>
#include <string>

namespace {
std::mutex g_mutex;
std::wstring g_path = L"mobile_spoof.log";
}

void logInit(void* ownModule)
{
    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(static_cast<HMODULE>(ownModule), buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return;
    std::wstring p(buf, n);
    const auto slash = p.find_last_of(L"\\/");
    g_path = (slash == std::wstring::npos ? L"" : p.substr(0, slash + 1)) + L"mobile_spoof.log";
}

void logLine(std::string_view line)
{
    std::scoped_lock lock(g_mutex);
    std::ofstream f(g_path, std::ios::app);
    if (f) f << line << '\n';
}
