#ifdef _WIN32
#include <windows.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __linux__
#include <sys/ptrace.h>
#include <unistd.h>
#endif

int main() {
    printf("Anti-debugging and anti-VM test binary\n");

    // Common anti-debugging strings for static detection
    const char* debug_strings[] = {
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "ptrace(PTRACE_TRACEME",
        "TracerPid",
        "INT3"
    };

    // Common anti-VM strings for static detection
    const char* vm_strings[] = {
        "vmware",
        "virtualbox",
        "vbox",
        "qemu",
        "xen",
        "parallels",
        "vmx",
        "vmtoolsd",
        "vboxguest",
        "CPUID"
    };

    printf("Embedded anti-debugging techniques:\n");
    for (int i = 0; i < sizeof(debug_strings) / sizeof(debug_strings[0]); i++) {
        printf("- %s\n", debug_strings[i]);
    }

    printf("\nEmbedded anti-VM techniques:\n");
    for (int i = 0; i < sizeof(vm_strings) / sizeof(vm_strings[0]); i++) {
        printf("- %s\n", vm_strings[i]);
    }

#ifdef _WIN32
    // Windows-specific anti-debugging
    BOOL isDebuggerPresent = FALSE;

    // Method 1: IsDebuggerPresent API
    isDebuggerPresent = IsDebuggerPresent();
    printf("\nIsDebuggerPresent result: %s\n", isDebuggerPresent ? "Yes (debugger detected)" : "No");

    // Method 2: CheckRemoteDebuggerPresent API
    CheckRemoteDebuggerPresent(GetCurrentProcess(), &isDebuggerPresent);
    printf("CheckRemoteDebuggerPresent result: %s\n", isDebuggerPresent ? "Yes (debugger detected)" : "No");
#endif

#ifdef __linux__
    // Linux-specific anti-debugging

    // Method 1: ptrace anti-attach
    if (ptrace(PTRACE_TRACEME, 0, 1, 0) < 0) {
        printf("\nptrace detection: Debugger detected\n");
    } else {
        printf("\nptrace detection: No debugger detected\n");
        // Detach
        ptrace(PTRACE_DETACH, 0, 1, 0);
    }

    // Method 2: Check TracerPid
    FILE* fp = fopen("/proc/self/status", "r");
    if (fp) {
        char line[256];
        int tracer_pid = 0;

        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                tracer_pid = atoi(line + 10);
                break;
            }
        }

        fclose(fp);

        printf("TracerPid detection: %s (pid: %d)\n",
               tracer_pid != 0 ? "Debugger detected" : "No debugger detected",
               tracer_pid);
    }
#endif

    printf("\nTest complete\n");
    return 0;
}
