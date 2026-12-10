# Shared helper for multi-hop Windows process-ancestry atomics.
#
# Compiles an inert C# launcher that simply starts its first argument with the
# remaining arguments and waits for it to exit. Copying that launcher to two
# decoy names (for example chrome.exe -> helper.exe -> certutil.exe) builds a
# real three-process chain so Rustinel records AncestorImages without launching
# any real browser or Office binary.
function New-AtomicAncestryLauncher {
    param([string]$Directory)
    $exe = Join-Path $Directory 'launcher.exe'
    $source = @'
using System;
using System.Diagnostics;

public static class RustinelAtomicLauncher {
    public static int Main(string[] args) {
        if (args.Length < 1) return 1;
        var psi = new ProcessStartInfo {
            FileName = args[0],
            UseShellExecute = false,
            CreateNoWindow = true
        };
        if (args.Length > 1) {
            var quoted = new string[args.Length - 1];
            for (int i = 1; i < args.Length; i++) {
                quoted[i - 1] = "\"" + args[i].Replace("\"", "\\\"") + "\"";
            }
            psi.Arguments = string.Join(" ", quoted);
        }
        using (var proc = Process.Start(psi)) {
            if (proc == null) return 2;
            proc.WaitForExit(15000);
        }
        return 0;
    }
}
'@
    Add-Type -TypeDefinition $source -OutputAssembly $exe -OutputType ConsoleApplication -ErrorAction Stop
    return $exe
}
