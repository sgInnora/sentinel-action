#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#include <sys/time.h>
#include <sys/utsname.h>
#endif
#include <stdio.h>
#include <string.h>
#include <time.h>

int main() {
    printf("Sandbox evasion test binary\n");

    // Time-based evasion
    printf("Sleeping for 10 seconds to evade sandboxes...\n");
    #ifdef _WIN32
    Sleep(10000);
    #else
    sleep(10);
    #endif

    // Time acceleration check
    #ifdef _WIN32
    LARGE_INTEGER start, end, freq;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);

    // Simple calculation loop
    int sum = 0;
    for (int i = 0; i < 1000000; i++) {
        sum += i;
    }

    QueryPerformanceCounter(&end);
    double elapsed = (double)(end.QuadPart - start.QuadPart) / freq.QuadPart;

    if (elapsed < 0.00001) {
        printf("Time acceleration detected! Possible sandbox.\n");
    } else {
        printf("Time measurement normal: %f seconds\n", elapsed);
    }
    #else
    // Use gettimeofday for Unix systems
    struct timeval start, end;
    gettimeofday(&start, NULL);

    // Simple calculation loop
    int sum = 0;
    for (int i = 0; i < 1000000; i++) {
        sum += i;
    }

    gettimeofday(&end, NULL);
    double elapsed = (end.tv_sec - start.tv_sec) + (end.tv_usec - start.tv_usec) / 1000000.0;

    if (elapsed < 0.00001) {
        printf("Time acceleration detected! Possible sandbox.\n");
    } else {
        printf("Time measurement normal: %f seconds\n", elapsed);
    }
    #endif

    // Environment detection
    const char *sandbox_names[] = {
        "sandbox",
        "cuckoo",
        "vmware",
        "virtualbox",
        "vbox",
        "qemu",
        "analysis",
        "malware"
    };

    char hostname[256];
    #ifdef _WIN32
    DWORD size = sizeof(hostname);
    GetComputerNameA(hostname, &size);
    #else
    gethostname(hostname, sizeof(hostname));
    #endif

    printf("Hostname: %s\n", hostname);

    for (int i = 0; i < sizeof(sandbox_names) / sizeof(sandbox_names[0]); i++) {
        if (strstr(hostname, sandbox_names[i]) != NULL) {
            printf("Detected sandbox hostname pattern: %s\n", sandbox_names[i]);
        }
    }

    // Process enumeration check
    #ifdef _WIN32
    printf("Checking running processes...\n");
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32 pe32;
        pe32.dwSize = sizeof(PROCESSENTRY32);

        if (Process32First(hSnapshot, &pe32)) {
            do {
                // Check for analysis tools by name
                if (strstr(pe32.szExeFile, "wireshark") != NULL ||
                    strstr(pe32.szExeFile, "procmon") != NULL ||
                    strstr(pe32.szExeFile, "ollydbg") != NULL ||
                    strstr(pe32.szExeFile, "ida") != NULL ||
                    strstr(pe32.szExeFile, "x64dbg") != NULL) {
                    printf("Analysis tool detected: %s\n", pe32.szExeFile);
                }
            } while (Process32Next(hSnapshot, &pe32));
        }

        CloseHandle(hSnapshot);
    }
    #else
    printf("Would check for analysis processes on Linux/macOS\n");
    #endif

    // Network connectivity check
    printf("Would check network connectivity to: https://www.google.com\n");

    // Anti-analysis detection strings
    const char *analysis_tools[] = {
        "wireshark",
        "ollydbg",
        "ida pro",
        "x64dbg",
        "process hacker",
        "process monitor",
        "procmon",
        "immunity debugger",
        "windbg",
        "gdb",
        "radare",
        "ghidra"
    };

    for (int i = 0; i < sizeof(analysis_tools) / sizeof(analysis_tools[0]); i++) {
        printf("Would check for analysis tool: %s\n", analysis_tools[i]);
    }

    printf("Test complete\n");
    return 0;
}
