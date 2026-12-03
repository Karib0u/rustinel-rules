# Shared helper for the process-access and remote-thread atomics.
#
# Compiles an inert fixture into a new directory under -Root, by default
# $env:TEMP, a user-writable path, as the rules expect for loaders. The fixture can:
#   open <pid> <mask>  request a handle with the given access mask, then close it
#   inject <pid>       start a thread at kernel32!ExitThread in the target, which
#                      exits at once; nothing is written to the target's memory
#   sleep              stay alive as an injection target
# Process access events need Rustinel's `windows.etw_process_access = true`,
# which the atomic harness sets.
function New-AtomicAccessFixture {
    param([string]$Root = $env:TEMP)
    $dir = Join-Path $Root "rustinel-atomic-$([Guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
    $fixture = Join-Path $dir 'fixture.exe'
    $source = @'
using System;
using System.Runtime.InteropServices;

public static class RustinelAtomicAccess {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
    static extern IntPtr GetModuleHandle(string name);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
    static extern IntPtr GetProcAddress(IntPtr module, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateRemoteThread(IntPtr process, IntPtr attributes, UIntPtr stack,
        IntPtr start, IntPtr parameter, uint flags, out uint threadId);
    [DllImport("kernel32.dll")]
    static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    public static int Main(string[] args) {
        if (args.Length == 1 && args[0] == "sleep") {
            System.Threading.Thread.Sleep(20000);
            return 0;
        }
        if (args.Length == 3 && args[0] == "open") {
            uint mask = Convert.ToUInt32(args[2], 16);
            IntPtr handle = OpenProcess(mask, false, uint.Parse(args[1]));
            // A denied request is still an access attempt the rules match.
            if (handle != IntPtr.Zero) CloseHandle(handle);
            System.Threading.Thread.Sleep(1000);
            return 0;
        }
        if (args.Length == 2 && args[0] == "inject") {
            // PROCESS_CREATE_THREAD | VM_OPERATION | VM_WRITE | QUERY_INFORMATION
            IntPtr process = OpenProcess(0x42a, false, uint.Parse(args[1]));
            if (process == IntPtr.Zero) return 2;
            IntPtr exit = GetProcAddress(GetModuleHandle("kernel32.dll"), "ExitThread");
            uint threadId;
            IntPtr thread = CreateRemoteThread(process, IntPtr.Zero, UIntPtr.Zero, exit,
                IntPtr.Zero, 0, out threadId);
            if (thread == IntPtr.Zero) { CloseHandle(process); return 3; }
            WaitForSingleObject(thread, 5000);
            CloseHandle(thread);
            CloseHandle(process);
            System.Threading.Thread.Sleep(1000);
            return 0;
        }
        return 1;
    }
}
'@
    Add-Type -TypeDefinition $source -OutputAssembly $fixture -OutputType ConsoleApplication -ErrorAction Stop
    return $fixture
}

function Invoke-AtomicFixture {
    param([string]$Fixture, [string[]]$Arguments)
    $process = Start-Process -FilePath $Fixture -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop
    if ($process.ExitCode -ne 0) {
        throw "Access fixture $($Arguments -join ' ') exited with code $($process.ExitCode)"
    }
}
