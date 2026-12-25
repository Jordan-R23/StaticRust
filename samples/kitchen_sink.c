/* Static fixture for RustSec. main does not call the imported APIs. */
#define _WIN32_WINNT 0x0A00

#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <winhttp.h>
#include <urlmon.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <stdio.h>

#pragma comment(lib, "kernel32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "delayimp.lib")
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:tls_callback_func")

__declspec(dllimport) void NTAPI NtAllocateVirtualMemory(void);
__declspec(dllimport) void NTAPI NtProtectVirtualMemory(void);
__declspec(dllimport) void NTAPI NtWriteVirtualMemory(void);
__declspec(dllimport) void NTAPI NtReadVirtualMemory(void);
__declspec(dllimport) void NTAPI NtCreateThreadEx(void);
__declspec(dllimport) void NTAPI RtlCreateUserThread(void);
__declspec(dllimport) void NTAPI NtQueueApcThread(void);
__declspec(dllimport) void NTAPI NtUnmapViewOfSection(void);
__declspec(dllimport) void NTAPI NtResumeThread(void);
__declspec(dllimport) void NTAPI NtQueryInformationProcess(void);
__declspec(dllimport) void NTAPI LdrLoadDll(void);
__declspec(dllimport) void NTAPI LdrGetProcedureAddress(void);

static void *const g_kept[] = {
    (void *)VirtualAlloc,
    (void *)VirtualAllocEx,
    (void *)VirtualProtect,
    (void *)VirtualProtectEx,
    (void *)WriteProcessMemory,
    (void *)ReadProcessMemory,
    (void *)CreateRemoteThread,
    (void *)CreateRemoteThreadEx,
    (void *)OpenProcess,
    (void *)QueueUserAPC,
    (void *)ResumeThread,
    (void *)SuspendThread,
    (void *)CreateProcessA,
    (void *)CreateProcessW,
    (void *)WinExec,
    (void *)LoadLibraryA,
    (void *)LoadLibraryW,
    (void *)LoadLibraryExA,
    (void *)LoadLibraryExW,
    (void *)GetProcAddress,
    (void *)GetModuleHandleA,
    (void *)GetModuleHandleW,
    (void *)CreateFileMappingA,
    (void *)CreateFileMappingW,
    (void *)MapViewOfFile,
    (void *)CreateMutexA,
    (void *)CreateMutexW,
    (void *)CreateToolhelp32Snapshot,
    (void *)Process32FirstW,
    (void *)Process32NextW,
    (void *)IsDebuggerPresent,
    (void *)CheckRemoteDebuggerPresent,
    (void *)OutputDebugStringA,
    (void *)NtAllocateVirtualMemory,
    (void *)NtProtectVirtualMemory,
    (void *)NtWriteVirtualMemory,
    (void *)NtReadVirtualMemory,
    (void *)NtCreateThreadEx,
    (void *)RtlCreateUserThread,
    (void *)NtQueueApcThread,
    (void *)NtUnmapViewOfSection,
    (void *)NtResumeThread,
    (void *)NtQueryInformationProcess,
    (void *)LdrLoadDll,
    (void *)LdrGetProcedureAddress,
    (void *)SetWindowsHookExA,
    (void *)SetWindowsHookExW,
    (void *)InternetOpenA,
    (void *)InternetOpenW,
    (void *)InternetConnectA,
    (void *)InternetConnectW,
    (void *)InternetOpenUrlA,
    (void *)InternetOpenUrlW,
    (void *)HttpSendRequestA,
    (void *)HttpSendRequestW,
    (void *)WinHttpOpen,
    (void *)WinHttpConnect,
    (void *)WinHttpSendRequest,
    (void *)URLDownloadToFileA,
    (void *)URLDownloadToFileW,
    (void *)RegOpenKeyExA,
    (void *)RegOpenKeyExW,
    (void *)RegCreateKeyExA,
    (void *)RegCreateKeyExW,
    (void *)RegSetValueExA,
    (void *)RegSetValueExW,
    (void *)ShellExecuteA,
    (void *)ShellExecuteW,
    (void *)ShellExecuteExA,
    (void *)ShellExecuteExW,
    (void *)WSAStartup,
    (void *)connect,
    (void *)send,
    (void *)recv,
};

#pragma pack(push, 1)
static const struct {
    char api[13];
    char name[27];
} g_mutex = {"CreateMutexA", "Global\\RustSecFixtureMutex"};
#pragma pack(pop)

static const char g_iocs[] =
    "http://fixture.rustsec.test/callback\0"
    "https://updates.example.test/stage\0"
    "ftp://files.example.test/drop\0"
    "hxxp://defanged.example.test/gate\0"
    "www.fixture.example.test/panel\0"
    "203.0.113.10\0"
    "198.51.100.23\0"
    "beacon.example.test\0"
    "HKLM\\Software\\RustSec\\Fixture\0"
    "HKCU\\Software\\RustSec\\Fixture\0"
    "password=hunter2\0"
    "api_key=fixture-key\0"
    "Authorization: Bearer fixture\0"
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run\0"
    "C:\\Windows\\System32\\cmd.exe\0"
    "powershell.exe\0"
    "payload";

#pragma section("UPX0", read)
__declspec(allocate("UPX0")) unsigned char g_upx0[512] = {
#include "kitchen_sink_upx.inc"
};

#pragma section(".themida", read)
__declspec(allocate(".themida")) char g_themida[8] = "themida";

#pragma section(".vmp0", read)
__declspec(allocate(".vmp0")) char g_vmp0[8] = "vmp0";

#pragma section(".enigma1", read)
__declspec(allocate(".enigma1")) char g_enigma1[8] = "enigma1";

#pragma section(".aspack", read)
__declspec(allocate(".aspack")) char g_aspack[8] = "aspack";

#pragma section(".MPRESS1", read)
__declspec(allocate(".MPRESS1")) char g_mpress[8] = "mpress";

#pragma section(".petite", read)
__declspec(allocate(".petite")) char g_petite[8] = "petite";

#pragma section(".nsp0", read)
__declspec(allocate(".nsp0")) char g_nsp0[8] = "nsp0";

#pragma section("pec1", read)
__declspec(allocate("pec1")) char g_pec1[8] = "pec1";

#pragma section(".fsg", read)
__declspec(allocate(".fsg")) char g_fsg[8] = "fsg";

#pragma section("MEW", read)
__declspec(allocate("MEW")) char g_mew[8] = "mew";

static void NTAPI tls_callback(PVOID module, DWORD reason, PVOID reserved) {
    (void)module;
    (void)reason;
    (void)reserved;
}

#pragma const_seg(".CRT$XLB")
EXTERN_C const PIMAGE_TLS_CALLBACK tls_callback_func = tls_callback;
#pragma const_seg()

__declspec(dllexport) int RustSecFixtureExport(void) {
    return 1;
}

int main(void) {
    unsigned mix = g_upx0[0];
    mix ^= (unsigned char)g_themida[0];
    mix ^= (unsigned char)g_vmp0[0];
    mix ^= (unsigned char)g_enigma1[0];
    mix ^= (unsigned char)g_aspack[0];
    mix ^= (unsigned char)g_mpress[0];
    mix ^= (unsigned char)g_petite[0];
    mix ^= (unsigned char)g_nsp0[0];
    mix ^= (unsigned char)g_pec1[0];
    mix ^= (unsigned char)g_fsg[0];
    mix ^= (unsigned char)g_mew[0];
    mix ^= (unsigned char)g_mutex.name[0];
    mix ^= (unsigned char)g_iocs[0];
    printf("rustsec fixture %p %u\n", (void *)g_kept, mix);
    return 0;
}
