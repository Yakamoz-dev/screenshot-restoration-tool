/* wda_inject.c
 * Minimal injection DLL. To avoid disturbing the target process
 * (especially Electron / Chromium based apps) it intentionally:
 *   - does no work inside DllMain;
 *   - creates no threads, enumerates no windows, walks no child windows,
 *     writes no files and never unloads itself;
 *   - exports a single function WdaSetAll, invoked by a second
 *     CreateRemoteThread from the manager, which only touches the HWNDs
 *     explicitly supplied by the manager.
 * Depends only on kernel32.dll / user32.dll, no dynamic CRT.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#define WDA_NONE_VALUE 0x00000000ul

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(hModule);  /* skip THREAD_ATTACH notifications */
    return TRUE;
}

/* lpParam points to a block of memory in the target process, fixed layout
 * (works for both x86 and x64):
 *   DWORD count;
 *   DWORD reserved;
 *   unsigned long long hwnd[count];
 *   DWORD err[count];        <- filled by this function, 0 means success
 * Thread exit code = number of windows that failed.
 */
__declspec(dllexport) DWORD WINAPI WdaSetAll(LPVOID lpParam)
{
    DWORD *raw = (DWORD *)lpParam;
    DWORD n = raw[0];
    unsigned long long *hwnds = (unsigned long long *)(raw + 2);
    DWORD *errs = (DWORD *)((char *)lpParam + 8 + 8 * n);
    DWORD i, failed = 0;

    if (n == 0 || n > 4096) return 0xFFFFFFFFul;
    for (i = 0; i < n; ++i) {
        HWND h = (HWND)(ULONG_PTR)hwnds[i];
        if (SetWindowDisplayAffinity(h, WDA_NONE_VALUE)) {
            errs[i] = 0ul;
        } else {
            errs[i] = GetLastError();
            ++failed;
        }
    }
    return failed;
}
