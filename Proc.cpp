#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "psapi.lib")

#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)

typedef NTSTATUS(WINAPI* PNT_QUERY_SYSTEM_INFORMATION)(
    SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);

static PNT_QUERY_SYSTEM_INFORMATION g_origNtQuerySysInfo = nullptr;
static wchar_t g_TargetName[260] = { 0 };
static int     g_HideCount = 0;

static bool MatchesTargetName(UNICODE_STRING* imageName) {
    if (!imageName || !imageName->Buffer || imageName->Length == 0) return false;
    if (g_TargetName[0] == 0) return false;
    USHORT chars = imageName->Length / sizeof(WCHAR);
    size_t targetLen = wcslen(g_TargetName);
    if (chars != targetLen) return false;
    return _wcsnicmp(imageName->Buffer, g_TargetName, targetLen) == 0;
}

static NTSTATUS WINAPI HookNtQuerySysInfo(
    SYSTEM_INFORMATION_CLASS cls, PVOID info, ULONG len, PULONG retLen)
{
    NTSTATUS status = g_origNtQuerySysInfo(cls, info, len, retLen);

    if (cls == SystemProcessInformation && status == STATUS_SUCCESS && info && g_TargetName[0] != 0) {
        SYSTEM_PROCESS_INFORMATION* prev = nullptr;
        SYSTEM_PROCESS_INFORMATION* cur  = (SYSTEM_PROCESS_INFORMATION*)info;

        while (cur) {
            ULONG nextOff = cur->NextEntryOffset;

            if (MatchesTargetName(&cur->ImageName)) {
                g_HideCount++;
                wprintf(L"  [HIDE] matched  #%d  \"%ls\"  (PID %llu)  -> unlinking\n",
                        g_HideCount,
                        cur->ImageName.Buffer ? cur->ImageName.Buffer : L"(no name)",
                        (unsigned long long)(uintptr_t)cur->UniqueProcessId);

                if (prev) {
                    prev->NextEntryOffset = (nextOff == 0)
                        ? 0
                        : prev->NextEntryOffset + nextOff;
                } else {
                    if (nextOff == 0) { memset(cur, 0, sizeof(*cur)); break; }
                    memmove(cur, (PUCHAR)cur + nextOff,
                            len - (ULONG)((PUCHAR)cur - (PUCHAR)info) - nextOff);
                }
                if (nextOff == 0) break;
                cur = (SYSTEM_PROCESS_INFORMATION*)((PUCHAR)cur + (prev ? prev->NextEntryOffset : 0));
                continue;
            }
            prev = cur;
            cur = (nextOff == 0) ? nullptr : (SYSTEM_PROCESS_INFORMATION*)((PUCHAR)cur + nextOff);
        }
    }
    return status;
}

static IMAGE_THUNK_DATA* FindIatForNtQuerySysInfo(void) {
    MODULEINFO mi = {};
    if (!GetModuleInformation(GetCurrentProcess(), GetModuleHandleW(nullptr), &mi, sizeof(mi)))
        return nullptr;

    BYTE* base = (BYTE*)mi.lpBaseOfDll;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;

    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir.VirtualAddress == 0) return nullptr;

    IMAGE_IMPORT_DESCRIPTOR* desc = (IMAGE_IMPORT_DESCRIPTOR*)(base + impDir.VirtualAddress);
    while (desc->Characteristics != 0) {
        const char* dllName = (const char*)(base + desc->Name);
        if (_stricmp(dllName, "ntdll.dll") == 0) {
            IMAGE_THUNK_DATA* intEntry = (IMAGE_THUNK_DATA*)(base + desc->OriginalFirstThunk);
            IMAGE_THUNK_DATA* iatEntry = (IMAGE_THUNK_DATA*)(base + desc->FirstThunk);
            while (!(intEntry->u1.Ordinal & IMAGE_ORDINAL_FLAG) && intEntry->u1.AddressOfData) {
                IMAGE_IMPORT_BY_NAME* byName = (IMAGE_IMPORT_BY_NAME*)(base + intEntry->u1.AddressOfData);
                if (strcmp((const char*)byName->Name, "NtQuerySystemInformation") == 0)
                    return iatEntry;
                intEntry++; iatEntry++;
            }
        }
        desc++;
    }
    return nullptr;
}

static void EnumerateAndShow(void) {
    wprintf(L"\n[*] Enumerating process list via NtQuerySystemInformation\n");
    wprintf(L"    (hook is live — target will be unlinked)\n\n");

    ULONG size = 0;
    g_origNtQuerySysInfo(SystemProcessInformation, nullptr, 0, &size);
    if (size == 0) { wprintf(L"    [!] size 0\n"); return; }

    std::vector<BYTE> buf(size);
    NTSTATUS st = g_origNtQuerySysInfo(SystemProcessInformation, buf.data(), size, &size);
    if (st != STATUS_SUCCESS) { wprintf(L"    [!] failed 0x%08X\n", st); return; }

    int entries = 0;
    bool targetSeen = false;
    SYSTEM_PROCESS_INFORMATION* cur = (SYSTEM_PROCESS_INFORMATION*)buf.data();

    while (cur) {
        entries++;
        if (cur->ImageName.Buffer && cur->ImageName.Length > 0) {
            USHORT chars = cur->ImageName.Length / sizeof(WCHAR);
            bool isTarget = (chars == wcslen(g_TargetName)) &&
                            _wcsnicmp(cur->ImageName.Buffer, g_TargetName, chars) == 0;
            wprintf(L"    %ls  %ls  (PID %llu)\n",
                    isTarget ? L"[VISIBLE]" : L"[  seen ]",
                    cur->ImageName.Buffer,
                    (unsigned long long)(uintptr_t)cur->UniqueProcessId);
            if (isTarget) targetSeen = true;
        }
        if (cur->NextEntryOffset == 0) break;
        cur = (SYSTEM_PROCESS_INFORMATION*)((PUCHAR)cur + cur->NextEntryOffset);
    }

    wprintf(L"\n[*] Enumerated %d entries\n", entries);
    if (!targetSeen && g_TargetName[0]) wprintf(L"[+] Target \"%ls\" was NOT returned — hook worked\n", g_TargetName);
    else if (targetSeen) wprintf(L"[!] Target \"%ls\" WAS returned — hook did not fire\n", g_TargetName);
}

int wmain() {
    SetConsoleTitleW(L"PROC HIDER — BY GHOST CORP");
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(hOut, &csbi))
        SetConsoleTextAttribute(hOut, FOREGROUND_GREEN | FOREGROUND_INTENSITY);

    wprintf(L"\n");
    wprintf(L"  +--------------------------------------------------+\n");
    wprintf(L"  |              P R O C   H I D E R                 |\n");
    wprintf(L"  |            [ </>  BY  GHOST CORP ]               |\n");
    wprintf(L"  +--------------------------------------------------+\n\n");
    if (GetConsoleScreenBufferInfo(hOut, &csbi))
        SetConsoleTextAttribute(hOut, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) { wprintf(L"  [!] ntdll not found\n"); return 1; }

    g_origNtQuerySysInfo = (PNT_QUERY_SYSTEM_INFORMATION)GetProcAddress(ntdll, "NtQuerySystemInformation");
    if (!g_origNtQuerySysInfo) { wprintf(L"  [!] export not found\n"); return 1; }

    char input[260] = { 0 };
    wprintf(L"  ENTER PROCESS NAME : ");
    if (!fgets(input, sizeof(input), stdin)) return 1;
    size_t len = strlen(input);
    while (len > 0 && (input[len-1] == '\n' || input[len-1] == '\r')) input[--len] = 0;
    if (len == 0) { wprintf(L"  [!] empty\n"); return 1; }
    if (len > 4 && _stricmp(input + len - 4, ".exe") == 0) { input[len - 4] = 0; len -= 4; }
    MultiByteToWideChar(CP_UTF8, 0, input, -1, g_TargetName, 260);

    wprintf(L"\n  [*] Target name : %ls\n", g_TargetName);

    wprintf(L"\n  [*] Locating NtQuerySystemInformation IAT entry...\n");
    IMAGE_THUNK_DATA* iat = FindIatForNtQuerySysInfo();
    if (!iat) { wprintf(L"  [!] IAT entry not found\n"); return 1; }

    wprintf(L"  [+] IAT entry at %p\n", (void*)iat);
    wprintf(L"      original = %p\n", (void*)iat->u1.Function);
    wprintf(L"      hook     = %p\n", (void*)HookNtQuerySysInfo);

    DWORD oldProt = 0;
    if (!VirtualProtect(&iat->u1.Function, sizeof(uintptr_t), PAGE_READWRITE, &oldProt)) {
        wprintf(L"  [!] VirtualProtect failed\n"); return 1;
    }
    g_origNtQuerySysInfo = (PNT_QUERY_SYSTEM_INFORMATION)iat->u1.Function;
    iat->u1.Function = (uintptr_t)HookNtQuerySysInfo;
    VirtualProtect(&iat->u1.Function, sizeof(uintptr_t), oldProt, &oldProt);

    wprintf(L"  [+] Hook installed\n");

    EnumerateAndShow();

    wprintf(L"\n  +--------------------------------------------------+\n");
    wprintf(L"  |  PROCESS HIDDEN  |  Hook live in this process     |\n");
    wprintf(L"  |  r = re-enum  |  q = quit (restore IAT)          |\n");
    wprintf(L"  +--------------------------------------------------+\n");

    char cmd[64];
    while (true) {
        wprintf(L"\n  > ");
        if (!fgets(cmd, sizeof(cmd), stdin)) break;
        if (cmd[0] == 'q' || cmd[0] == 'Q') break;
        if (cmd[0] == 'r' || cmd[0] == 'R') EnumerateAndShow();
    }

    DWORD old2 = 0;
    if (VirtualProtect(&iat->u1.Function, sizeof(uintptr_t), PAGE_READWRITE, &old2)) {
        iat->u1.Function = (uintptr_t)g_origNtQuerySysInfo;
        VirtualProtect(&iat->u1.Function, sizeof(uintptr_t), old2, &old2);
    }

    wprintf(L"\n  [*] Hook removed. %d hide events.\n", g_HideCount);
    return 0;
}
