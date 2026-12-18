# ProcessHider
FILE HIDER
[ </> BY GHOST CORP ]

User-mode directory enumeration hider. Inline-hooks ntdll!NtQueryDirectoryFile and ntdll!NtQueryDirectoryFileEx in its own process. Unlinks a user-specified filename from any directory enumeration result in that process.

Overview
file_hider.exe installs two inline hooks (16-byte absolute jump patches) on the syscall stubs ntdll!NtQueryDirectoryFile and NtQueryDirectoryFileEx. When a directory query returns, the hook walks the returned FILE_*_DIRECTORY_INFORMATION linked list, finds entries matching the target name, and unlinks them. The caller never sees those entries.

Runs user-mode: no driver, no kernel, no admin rights.

How it works
Resolves ntdll!NtQueryDirectoryFile and NtQueryDirectoryFileEx addresses
For each:
VirtualProtect(PAGE_EXECUTE_READWRITE) on the first 16 bytes
Saves original bytes to a trampoline in newly-allocated RWX memory
Installs an absolute jump FF 25 00 00 00 00 <addr> at the first 16 bytes pointing at our hook
Trampoline ends with an absolute jump back to function + 16
Hook calls the real function (via trampoline), then walks the returned buffer
For each FILE_*_DIRECTORY_INFORMATION record:
If FileName matches the target: unlink from the list (adjust previous entry's NextEntryOffset, or memmove next over it, or zero if only entry)
Supported info classes:
FileDirectoryInformation
FileFullDirectoryInformation
FileBothDirectoryInformation
FileIdFullDirectoryInformation
FileIdBothDirectoryInformation
On exit: nothing to restore — inline hooks die with the process
Requirements
Windows 10/11 x64
No driver, no admin rights
