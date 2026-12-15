<#
.SYNOPSIS
    MCSS v2 - Minecraft screenshare analyzer (built with crystal PvP checks in mind).

.DESCRIPTION
    Opens a small GUI listing running Java/Minecraft processes (with PIDs). Pick one and
    MCSS will inspect the RUNNING game, not just the .minecraft folder:

      * JVM arguments           (-javaagent, -agentpath, -Xbootclasspath, fabric.addMods ...)
      * Live process memory     (cheat client / module strings in ASCII and UTF-16)
      * Loaded modules          (unsigned or unexpected DLLs inside javaw)
      * Manual-mapped PE images (classic DLL-injection indicator) and RWX regions
      * Jars referenced by the game (finds jars outside mods\ and jars deleted after launch)
      * Every mod jar           (hash, Modrinth / CurseForge origin, obfuscation heuristics,
                                 string-encryption / injection API indicators, cheat strings)
      * System integrity        (cleared event logs, stopped services, time changes, Defender exclusions)

    Results are written to a local HTML report which opens in your browser.

    PRIVACY: the script only READS data. The only network traffic is the optional
    hash lookup (SHA1 / CurseForge fingerprint of mod jars -> Modrinth / CurseForge APIs).
    Untick "Online source check" to stay fully offline. Run it only with the consent of the
    person being checked, and read the source first.

    LIMITS: strings that were wiped from memory, hidden/kernel-level injectors and hardware
    cheats cannot be seen from user mode. Hits are leads - verify context before acting.

.NOTES
    Needs 64-bit PowerShell 5.1+ and 64-bit Java. Run as Administrator for full results.
    Optional CurseForge API key: get one at https://console.curseforge.com and paste it in the GUI
    (or set $env:MCSS_CF_KEY before running).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\MCSS.ps1
#>

if ($PSVersionTable.PSVersion.Major -lt 5) { Write-Host 'PowerShell 5.1 or newer is required.'; return }
if (-not [Environment]::Is64BitProcess)    { Write-Host 'Please run this in 64-bit PowerShell (not the x86 one).'; return }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, System.IO.Compression.FileSystem

# =====================================================================
#  Native helpers (compiled once): process memory scanner + murmur2
# =====================================================================
if (-not ('MemScanner' -as [type])) {
$cs = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public class MemHit  { public string Pattern; public string Enc; public int Count; public string Sample; }
public class MemFlag { public string Kind; public string Addr; public long Size; public string Detail; }

public class MemScanner
{
    [StructLayout(LayoutKind.Sequential)]
    struct MBI { public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect; public ushort PartitionId; public IntPtr RegionSize; public uint State; public uint Protect; public uint Type; }

    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll")] static extern UIntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI mbi, UIntPtr len);

    class Variant { public byte[] Bytes; public int Pat; public bool Wide; public bool IsJar; }

    Variant[] vars;
    int[][] table = new int[256][];
    int[] counts;
    string[] samples;
    string[] pats;
    static byte[] lower = BuildLower();

    public volatile bool Done;
    public volatile int Percent;
    public string Error;
    public long Scanned;
    public bool Truncated;
    public long RwxCount;
    public long RwxBytes;
    public List<MemHit> Hits = new List<MemHit>();
    public List<MemFlag> Flags = new List<MemFlag>();
    public HashSet<string> JarPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    static byte[] BuildLower()
    {
        byte[] t = new byte[256];
        for (int i = 0; i < 256; i++) t[i] = (byte)((i >= 'A' && i <= 'Z') ? i + 32 : i);
        return t;
    }

    static Variant Make(string p, int idx, bool wide, bool jar)
    {
        byte[] src = Encoding.ASCII.GetBytes(p.ToLowerInvariant());
        byte[] b = src;
        if (wide)
        {
            b = new byte[src.Length * 2];
            for (int i = 0; i < src.Length; i++) { b[i * 2] = src[i]; b[i * 2 + 1] = 0; }
        }
        Variant v = new Variant();
        v.Bytes = b; v.Pat = idx; v.Wide = wide; v.IsJar = jar;
        return v;
    }

    public void Begin(int pid, string[] patterns)
    {
        pats = patterns;
        List<Variant> list = new List<Variant>();
        for (int i = 0; i < patterns.Length; i++)
        {
            list.Add(Make(patterns[i], i, false, false));
            list.Add(Make(patterns[i], i, true, false));
        }
        list.Add(Make(".jar", -1, false, true));
        list.Add(Make(".jar", -1, true, true));
        vars = list.ToArray();
        counts = new int[vars.Length];
        samples = new string[vars.Length];
        List<int>[] tmp = new List<int>[256];
        for (int v = 0; v < vars.Length; v++)
        {
            int fb = vars[v].Bytes[0];
            if (tmp[fb] == null) tmp[fb] = new List<int>();
            tmp[fb].Add(v);
        }
        for (int b = 0; b < 256; b++) if (tmp[b] != null) table[b] = tmp[b].ToArray();
        Thread t = new Thread(delegate() { Run(pid); });
        t.IsBackground = true;
        t.Start();
    }

    static bool Readable(MBI m)
    {
        return m.State == 0x1000 && (m.Protect & 0x100) == 0 && (m.Protect & 0xEE) != 0;
    }

    void Run(int pid)
    {
        IntPtr h = IntPtr.Zero;
        try
        {
            h = OpenProcess(0x0410, false, pid);
            if (h == IntPtr.Zero)
            {
                Error = "OpenProcess failed (Win32 error " + Marshal.GetLastWin32Error() + "). Run as Administrator.";
                return;
            }
            UIntPtr mbiSize = (UIntPtr)Marshal.SizeOf(typeof(MBI));
            long total = 0;
            long addr = 0;
            MBI m;
            while (addr < 0x7FFFFFFF0000L)
            {
                if (VirtualQueryEx(h, (IntPtr)addr, out m, mbiSize) == UIntPtr.Zero) break;
                long size = (long)m.RegionSize;
                if (Readable(m)) total += size;
                long next = (long)m.BaseAddress + size;
                if (next <= addr) break;
                addr = next;
            }

            const int CHUNK = 4 * 1024 * 1024;
            const int OVER = 1024;
            byte[] rb = new byte[CHUNK];
            byte[] buf = new byte[CHUNK + OVER];
            long cap = 12L * 1024 * 1024 * 1024;
            addr = 0;
            while (addr < 0x7FFFFFFF0000L)
            {
                if (VirtualQueryEx(h, (IntPtr)addr, out m, mbiSize) == UIntPtr.Zero) break;
                long size = (long)m.RegionSize;
                long baseA = (long)m.BaseAddress;
                if (Readable(m))
                {
                    CheckExec(h, m, baseA, size);
                    int carry = 0;
                    long off = 0;
                    while (off < size)
                    {
                        int want = (int)Math.Min((long)CHUNK, size - off);
                        IntPtr got;
                        bool ok = ReadProcessMemory(h, (IntPtr)(baseA + off), rb, (IntPtr)want, out got);
                        if (!ok || (long)got <= 0) { off += want; carry = 0; continue; }
                        int n = (int)got;
                        Buffer.BlockCopy(rb, 0, buf, carry, n);
                        int len = carry + n;
                        ScanBuffer(buf, len, carry);
                        Scanned += n;
                        int keep = Math.Min(OVER, len);
                        Buffer.BlockCopy(buf, len - keep, buf, 0, keep);
                        carry = keep;
                        off += want;
                        if (total > 0) Percent = (int)Math.Min(99L, Scanned * 100 / total);
                        if (Scanned > cap) { Truncated = true; break; }
                    }
                }
                if (Truncated) break;
                long next = baseA + size;
                if (next <= addr) break;
                addr = next;
            }

            for (int v = 0; v < vars.Length; v++)
            {
                if (vars[v].IsJar || counts[v] == 0) continue;
                MemHit hh = new MemHit();
                hh.Pattern = pats[vars[v].Pat];
                hh.Enc = vars[v].Wide ? "UTF-16" : "ASCII";
                hh.Count = counts[v];
                hh.Sample = samples[v];
                Hits.Add(hh);
            }
            Percent = 100;
        }
        catch (Exception ex) { Error = ex.Message; }
        finally
        {
            if (h != IntPtr.Zero) CloseHandle(h);
            Done = true;
        }
    }

    void CheckExec(IntPtr h, MBI m, long baseA, long size)
    {
        uint p = m.Protect;
        if ((p & 0xF0) == 0) return;
        if (m.Type != 0x20000) return;               // private memory only
        if ((p & 0xC0) != 0) { RwxCount++; RwxBytes += size; }
        byte[] head = new byte[0x1000];
        IntPtr got;
        if (ReadProcessMemory(h, (IntPtr)baseA, head, (IntPtr)head.Length, out got) && (long)got >= 0x200)
        {
            if (head[0] == (byte)'M' && head[1] == (byte)'Z')
            {
                int e = BitConverter.ToInt32(head, 0x3C);
                if (e >= 0x40 && e <= 0xF00 && head[e] == (byte)'P' && head[e + 1] == (byte)'E')
                {
                    MemFlag f = new MemFlag();
                    f.Kind = "ManualMap";
                    f.Addr = "0x" + baseA.ToString("X");
                    f.Size = size;
                    f.Detail = "PE image (MZ/PE header) inside private executable memory";
                    Flags.Add(f);
                }
            }
        }
    }

    void ScanBuffer(byte[] buf, int len, int carry)
    {
        for (int i = 0; i < len; i++)
        {
            int[] cand = table[lower[buf[i]]];
            if (cand == null) continue;
            for (int c = 0; c < cand.Length; c++)
            {
                Variant v = vars[cand[c]];
                byte[] pb = v.Bytes;
                int pl = pb.Length;
                if (i + pl > len) continue;
                if (i + pl <= carry) continue;          // already counted in previous chunk
                int j = 1;
                while (j < pl && lower[buf[i + j]] == pb[j]) j++;
                if (j < pl) continue;
                if (v.IsJar) AddJar(buf, i, v.Wide);
                else
                {
                    counts[cand[c]]++;
                    if (samples[cand[c]] == null) samples[cand[c]] = Context(buf, len, i, pl, v.Wide);
                }
            }
        }
    }

    void AddJar(byte[] buf, int i, bool wide)
    {
        if (JarPaths.Count > 3000) return;
        int step = wide ? 2 : 1;
        List<char> chars = new List<char>();
        int k = i - step;
        int count = 0;
        while (k >= 0 && count < 320)
        {
            int ch;
            if (wide) { if (buf[k + 1] != 0) break; ch = buf[k]; }
            else ch = buf[k];
            if (ch < 32 || ch > 126 || ch == '"' || ch == '<' || ch == '>' || ch == '|' || ch == '*' || ch == '?' || ch == ';') break;
            chars.Add((char)ch);
            k -= step;
            count++;
        }
        chars.Reverse();
        string s = new string(chars.ToArray()) + ".jar";
        int start = -1;
        for (int idx = s.Length - 3; idx >= 0; idx--)
        {
            if (char.IsLetter(s[idx]) && s[idx + 1] == ':' && (s[idx + 2] == '\\' || s[idx + 2] == '/')) { start = idx; break; }
        }
        if (start < 0) return;
        string path = s.Substring(start).Replace('/', '\\');
        if (path.Length > 7 && path.Length < 330) JarPaths.Add(path);
    }

    static string Context(byte[] buf, int len, int i, int pl, bool wide)
    {
        StringBuilder sb = new StringBuilder();
        if (!wide)
        {
            int s = Math.Max(0, i - 40);
            int e = Math.Min(len, i + pl + 60);
            for (int k = s; k < e; k++) sb.Append(buf[k] >= 32 && buf[k] < 127 ? (char)buf[k] : '.');
        }
        else
        {
            int s = i - 80; if (s < 0) s = i % 2;
            int e = Math.Min(len - 1, i + pl + 120);
            for (int k = s; k + 1 < e; k += 2) sb.Append(buf[k + 1] == 0 && buf[k] >= 32 && buf[k] < 127 ? (char)buf[k] : '.');
        }
        return sb.ToString();
    }
}

public static class Hasher
{
    // CurseForge fingerprint: murmur2 (seed 1) over the file with whitespace bytes removed.
    public static uint Murmur2(byte[] data)
    {
        byte[] b = new byte[data.Length];
        int n = 0;
        for (int i = 0; i < data.Length; i++)
        {
            byte x = data[i];
            if (x == 9 || x == 10 || x == 13 || x == 32) continue;
            b[n++] = x;
        }
        const uint m = 0x5bd1e995;
        const int r = 24;
        uint h = 1 ^ (uint)n;
        int p = 0;
        while (n - p >= 4)
        {
            uint k = BitConverter.ToUInt32(b, p);
            k *= m; k ^= k >> r; k *= m;
            h *= m; h ^= k;
            p += 4;
        }
        switch (n - p)
        {
            case 3: h ^= (uint)b[p + 2] << 16; goto case 2;
            case 2: h ^= (uint)b[p + 1] << 8;  goto case 1;
            case 1: h ^= b[p]; h *= m; break;
        }
        h ^= h >> 13; h *= m; h ^= h >> 15;
        return h;
    }
}
'@
Add-Type -TypeDefinition $cs -Language CSharp
}

# =====================================================================
#  Detection lists
# =====================================================================
# HIGH: names that are essentially only seen in cheats -> "Detects".
$HighPatterns = @(
    'meteorclient','meteor-client','wurstclient','wurst-client','liquidbounce','rusherhack','thunderhack',
    'konasclient','phobosclient','gamesense','aristois','impactclient','futureclient','bleachhack',
    'vapeclient','novoline','argonclient','prestigeclient','dqrkware',
    'autocrystal','crystalaura','autohitcrystal','autoanchor','anchormacro','autodoublehand',
    'autoinventorytotem','hovertotem','killaura','triggerbot','aimassist'
)
# MEDIUM: generic / more ambiguous -> "Suspicious".
$MedPatterns = @(
    'autototem','autoclicker','aimbot','antiknockback','nofall','noslowdown','freecam','fakelag','autosprint',
    'selfdestruct','self destruct','self-destruct','stringcleaner','string cleaner','clearstrings'
)
$script:HighRe = New-Object Text.RegularExpressions.Regex((($HighPatterns | ForEach-Object { [regex]::Escape($_) }) -join '|'), 'IgnoreCase')
$script:MedRe  = New-Object Text.RegularExpressions.Regex((($MedPatterns  | ForEach-Object { [regex]::Escape($_) }) -join '|'), 'IgnoreCase')

# Unsigned natives that are normal inside a Minecraft JVM.
$NativeWhitelist = 'lwjgl|glfw|openal|jemalloc|jna|jnidispatch|sqlite|zstd|ffi|libusb|sodium|spng|stb|tinyfd|meshopt|nfd|sdl|opus|ogg|xxhash|lz4|bgfx|freetype|discord|steam'

$script:Events = New-Object System.Collections.ArrayList
function Add-Finding {
    param([string]$Cat, [string]$Sev, [string]$Title, [string]$Detail, [string[]]$Evidence = @())
    [void]$script:Events.Add([pscustomobject]@{
        cat = $Cat; sev = $Sev; title = $Title; detail = $Detail
        evidence = @($Evidence | Where-Object { $_ }); time = (Get-Date).ToString('HH:mm:ss')
    })
}
function Set-Status([string]$t) {
    if ($script:statusLabel) { $script:statusLabel.Text = $t }
    [Windows.Forms.Application]::DoEvents()
}

# =====================================================================
#  Jar analysis
# =====================================================================
function Get-JarInfo {
    param([string]$Path)
    $r = [ordered]@{ Classes = 0; Short = 0; NonAscii = 0; Confusable = 0; HasMeta = $false; ModId = ''; ModName = ''
                     ModVer = ''; Nested = @(); NameHits = @(); ContentHits = @(); Api = @(); Error = '' }
    $zip = $null
    try { $zip = [IO.Compression.ZipFile]::OpenRead($Path) }
    catch { $r.Error = $_.Exception.Message; return [pscustomobject]$r }

    try {
        $latin  = [Text.Encoding]::GetEncoding(28591)
        $apiMap = [ordered]@{
            'javax/crypto' = 'crypto (string encryption?)'; 'sun/misc/Unsafe' = 'Unsafe'; 'jdk/internal/misc/Unsafe' = 'Unsafe'
            'defineClass' = 'defineClass (dynamic class loading)'; 'java/lang/instrument' = 'java.lang.instrument'
            'com/sun/tools/attach' = 'Attach API'; 'URLClassLoader' = 'URLClassLoader'
            'java/lang/ProcessBuilder' = 'ProcessBuilder'; 'api/webhooks' = 'Discord webhook URL'
        }
        $api = @{}; $nameHits = @{}; $contentHits = @{}; $nested = @(); $read = 0
        foreach ($e in $zip.Entries) {
            $n = $e.FullName; $ln = $n.ToLowerInvariant()

            if ($ln -eq 'fabric.mod.json' -or $ln -eq 'quilt.mod.json' -or $ln -eq 'meta-inf/mods.toml' -or $ln -eq 'meta-inf/neoforge.mods.toml' -or $ln -eq 'mcmod.info') {
                $r.HasMeta = $true
                try {
                    $sr = New-Object IO.StreamReader($e.Open()); $txt = $sr.ReadToEnd(); $sr.Dispose()
                    if ($ln -eq 'fabric.mod.json') { $j = $txt | ConvertFrom-Json; $r.ModId = [string]$j.id; $r.ModName = [string]$j.name; $r.ModVer = [string]$j.version }
                    elseif ($ln -eq 'quilt.mod.json') { $j = $txt | ConvertFrom-Json; $r.ModId = [string]$j.quilt_loader.id; $r.ModName = [string]$j.quilt_loader.metadata.name; $r.ModVer = [string]$j.quilt_loader.version }
                    elseif ($ln -like '*.toml') {
                        if ($txt -match 'modId\s*=\s*"([^"]+)"')       { $r.ModId   = $Matches[1] }
                        if ($txt -match 'displayName\s*=\s*"([^"]+)"') { $r.ModName = $Matches[1] }
                    }
                } catch {}
            }
            if ($ln.EndsWith('.jar')) { $nested += $n }

            if ($nameHits.Count -lt 10) {
                $mm = $script:HighRe.Match($n); if ($mm.Success) { $nameHits["HIGH:$($mm.Value.ToLower())  ($n)"] = 1 }
                else { $mm = $script:MedRe.Match($n); if ($mm.Success) { $nameHits["MED:$($mm.Value.ToLower())  ($n)"] = 1 } }
            }

            if ($ln.EndsWith('.class') -and $ln -ne 'module-info.class' -and -not $ln.StartsWith('meta-inf/versions/')) {
                $r.Classes++
                $simple = [IO.Path]::GetFileNameWithoutExtension($n)
                if ($simple.Length -le 2) { $r.Short++ }
                if ($n -cmatch '[^\x20-\x7E]') { $r.NonAscii++ }
                if ($simple -cmatch '^[Il1]{5,}$' -or $simple -cmatch '^[O0o]{5,}$') { $r.Confusable++ }

                if ($read -lt 600 -and $e.Length -gt 0 -and $e.Length -lt 2MB) {
                    $read++
                    try {
                        $ms = New-Object IO.MemoryStream; $st = $e.Open(); $st.CopyTo($ms); $st.Dispose()
                        $txt = $latin.GetString($ms.ToArray()); $ms.Dispose()
                        foreach ($k in $apiMap.Keys) { if (-not $api.ContainsKey($k) -and $txt.Contains($k)) { $api[$k] = 1 } }
                        if ($contentHits.Count -lt 12) {
                            foreach ($mm in $script:HighRe.Matches($txt)) { $contentHits["HIGH:$($mm.Value.ToLower())"] = 1 }
                            foreach ($mm in $script:MedRe.Matches($txt))  { $contentHits["MED:$($mm.Value.ToLower())"]  = 1 }
                        }
                    } catch {}
                }
            }
        }
        $r.Nested      = $nested
        $r.NameHits    = @($nameHits.Keys)
        $r.ContentHits = @($contentHits.Keys)
        $r.Api         = @($api.Keys | ForEach-Object { $apiMap[$_] })
    }
    finally { $zip.Dispose() }
    [pscustomobject]$r
}

function Get-ModrinthInfo([string[]]$Sha1List) {
    $map = @{}
    $ua = 'MCSS-ScreenshareTool/2.0'
    for ($i = 0; $i -lt $Sha1List.Count; $i += 100) {
        $batch = $Sha1List[$i..([Math]::Min($i + 99, $Sha1List.Count - 1))]
        $body = '{"hashes":["' + ($batch -join '","') + '"],"algorithm":"sha1"}'
        $resp = Invoke-RestMethod -Method Post -Uri 'https://api.modrinth.com/v2/version_files' -Body $body `
                                  -ContentType 'application/json' -UserAgent $ua -TimeoutSec 25
        foreach ($p in $resp.PSObject.Properties) { $map[$p.Name.ToLower()] = $p.Value }
    }
    $ids = @($map.Values | ForEach-Object { $_.project_id } | Sort-Object -Unique)
    $names = @{}
    for ($i = 0; $i -lt $ids.Count; $i += 50) {
        $b = $ids[$i..([Math]::Min($i + 49, $ids.Count - 1))]
        $q = [Uri]::EscapeDataString('["' + ($b -join '","') + '"]')
        try {
            $projects = Invoke-RestMethod -Uri "https://api.modrinth.com/v2/projects?ids=$q" -UserAgent $ua -TimeoutSec 25
            foreach ($pr in $projects) { $names[$pr.id] = $pr.title }
        } catch {}
    }
    $out = @{}
    foreach ($k in $map.Keys) {
        $pid2 = $map[$k].project_id
        $title = if ($names.ContainsKey($pid2)) { $names[$pid2] } else { $pid2 }
        $out[$k] = "$title $($map[$k].version_number)"
    }
    $out
}

function Get-CurseForgeInfo([hashtable]$FpByHash, [string]$Key) {
    # $FpByHash: sha1 -> fingerprint. Returns sha1 -> mod name
    $out = @{}
    $hdr = @{ 'x-api-key' = $Key; 'Accept' = 'application/json' }
    $fps = @($FpByHash.Values | Sort-Object -Unique)
    if ($fps.Count -eq 0) { return $out }
    $body = '{"fingerprints":[' + ($fps -join ',') + ']}'
    $resp = Invoke-RestMethod -Method Post -Uri 'https://api.curseforge.com/v1/fingerprints/432' -Headers $hdr `
                              -Body $body -ContentType 'application/json' -TimeoutSec 25
    $byFp = @{}
    foreach ($m in $resp.data.exactMatches) { $byFp[[string]$m.file.fileFingerprint] = $m.id }
    $modIds = @($byFp.Values | Sort-Object -Unique)
    $names = @{}
    if ($modIds.Count -gt 0) {
        $mb = '{"modIds":[' + ($modIds -join ',') + ']}'
        $mr = Invoke-RestMethod -Method Post -Uri 'https://api.curseforge.com/v1/mods' -Headers $hdr -Body $mb -ContentType 'application/json' -TimeoutSec 25
        foreach ($mod in $mr.data) { $names[$mod.id] = $mod.name }
    }
    foreach ($h in $FpByHash.Keys) {
        $fp = [string]$FpByHash[$h]
        if ($byFp.ContainsKey($fp)) {
            $id = $byFp[$fp]
            $out[$h] = if ($names.ContainsKey($id)) { $names[$id] } else { "CurseForge project $id" }
        }
    }
    $out
}

# =====================================================================
#  The scan
# =====================================================================
function Invoke-McScan {
    param([int]$TargetPid, [bool]$Online, [string]$CfKey)

    $script:Events.Clear()
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Add-Finding warnings low 'Not running as Administrator' 'Memory access, Security log, Prefetch and Defender checks can be incomplete. Re-run from an elevated PowerShell for a full scan.'
    }

    # ---------------- process + JVM arguments
    Set-Status 'Reading process and JVM arguments...'
    $wmi = Get-CimInstance Win32_Process -Filter "ProcessId=$TargetPid"
    if (-not $wmi) { throw 'That process no longer exists.' }
    $cmd  = [string]$wmi.CommandLine
    $proc = Get-Process -Id $TargetPid -ErrorAction Stop
    $started = $null; try { $started = $proc.StartTime } catch {}

    $gameDir = ''
    if ($cmd -match '--gameDir\s+(?:"([^"]+)"|(\S+))') { $gameDir = if ($Matches[1]) { $Matches[1] } else { $Matches[2] } }
    if (-not $gameDir) { $gameDir = Join-Path $env:APPDATA '.minecraft' }
    $mcVer = ''; if ($cmd -match '--version\s+"?([^\s"]+)') { $mcVer = $Matches[1] }
    $acct  = ''; if ($cmd -match '--username\s+"?([^\s"]+)') { $acct  = $Matches[1] }
    $modsDir = Join-Path $gameDir 'mods'
    $javaHome = ''; try { $javaHome = Split-Path (Split-Path $proc.Path) } catch {}

    $jarMap = @{}   # lowercase path -> origin
    function Add-JarPath([string]$p, [string]$origin) {
        if (-not $p) { return }
        $k = $p.ToLowerInvariant()
        if (-not $jarMap.ContainsKey($k)) { $jarMap[$k] = [pscustomobject]@{ Path = $p; Origin = $origin } }
    }

    $argChecks = @(
        @{ re = '-javaagent:(?:"[^"]+"|\S+)';          cat = 'bypass'; sev = 'high';   title = 'Java agent attached (-javaagent)';               agent = $true }
        @{ re = '-agentpath:(?:"[^"]+"|\S+)';          cat = 'bypass'; sev = 'high';   title = 'Native agent attached (-agentpath)';             agent = $false }
        @{ re = '-agentlib:(?!jdwp)\S+';               cat = 'bypass'; sev = 'medium'; title = 'Native agent library (-agentlib)';               agent = $false }
        @{ re = '-agentlib:jdwp\S*';                   cat = 'suspicious'; sev = 'medium'; title = 'Debug agent (jdwp) enabled';                 agent = $false }
        @{ re = '-Xbootclasspath/a:(?:"[^"]+"|\S+)';   cat = 'bypass'; sev = 'high';   title = 'Extra jars on the boot class path';              agent = $false }
        @{ re = '-Dfabric\.addMods=(?:"[^"]+"|\S+)';   cat = 'bypass'; sev = 'high';   title = 'Fabric loads mods from a custom location';       agent = $false }
        @{ re = '-XX:\+EnableDynamicAgentLoading';     cat = 'suspicious'; sev = 'medium'; title = 'Dynamic agent loading explicitly enabled';   agent = $false }
        @{ re = '-XX:\+DisableAttachMechanism';        cat = 'suspicious'; sev = 'medium'; title = 'Attach mechanism disabled (blocks inspection tools)'; agent = $false }
        @{ re = '-Djdk\.attach\.allowAttachSelf=true'; cat = 'suspicious'; sev = 'medium'; title = 'Self-attach allowed';                        agent = $false }
    )
    foreach ($a in $argChecks) {
        foreach ($m in [regex]::Matches($cmd, $a.re)) {
            Add-Finding $a.cat $a.sev $a.title 'Found in the JVM command line of the selected process.' @($m.Value)
            if ($a.agent) {
                $agentPath = ($m.Value -replace '^-javaagent:', '' -replace '=.*$', '').Trim('"')
                Add-JarPath $agentPath 'javaagent'
            }
        }
    }

    # ---------------- loaded modules (DLL injection)
    Set-Status 'Inspecting loaded modules...'
    $modsLoaded = @()
    try { $modsLoaded = @($proc.Modules) } catch {
        Add-Finding warnings medium 'Could not list loaded modules' 'Access denied - run as Administrator to inspect injected DLLs.' @($_.Exception.Message)
    }
    $checked = 0
    foreach ($m in $modsLoaded) {
        $fp = $m.FileName
        if (-not $fp) { continue }
        if ($fp.StartsWith($env:windir, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($javaHome -and $fp.StartsWith($javaHome, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $leaf = Split-Path $fp -Leaf
        if ($script:HighRe.IsMatch($leaf)) {
            Add-Finding detects high "Module with cheat-like name loaded in the game: $leaf" 'A DLL whose file name matches a known cheat string is loaded in the process.' @($fp)
            continue
        }
        if ($checked -ge 150) { break }
        $checked++
        $sig = Get-AuthenticodeSignature -LiteralPath $fp -ErrorAction SilentlyContinue
        if ($sig -and $sig.Status -eq 'Valid') { continue }
        if ($leaf -match $NativeWhitelist -or $fp -match '\\(lwjgl|jna|natives)') { continue }
        $risky = $fp -match '\\(Temp|Downloads|Desktop|AppData\\Local\\Temp)\\'
        $cat = if ($risky) { 'suspicious' } else { 'warnings' }
        Add-Finding $cat 'medium' "Unsigned DLL loaded in the game: $leaf" 'Unsigned module that is not a known Minecraft/LWJGL native. Injected DLLs often look like this - verify the file.' @($fp, "Signature: $($sig.Status)")
    }

    # ---------------- memory scan
    Set-Status 'Scanning process memory...'
    $all = [string[]]($HighPatterns + $MedPatterns)
    $scanner = New-Object MemScanner
    $scanner.Begin($TargetPid, $all)
    while (-not $scanner.Done) {
        Set-Status ("Scanning process memory... {0}%  ({1:N0} MB)" -f $scanner.Percent, ($scanner.Scanned / 1MB))
        Start-Sleep -Milliseconds 80
    }
    if ($scanner.Error) {
        Add-Finding warnings high 'Memory scan failed' $scanner.Error
    } else {
        if ($scanner.Truncated) { Add-Finding warnings low 'Memory scan was capped' 'Scan stopped after 12 GB of readable memory.' }
        $byPat = @{}
        foreach ($h in $scanner.Hits) {
            if (-not $byPat.ContainsKey($h.Pattern)) { $byPat[$h.Pattern] = New-Object System.Collections.ArrayList }
            [void]$byPat[$h.Pattern].Add($h)
        }
        foreach ($p in $byPat.Keys) {
            $rows  = $byPat[$p]
            $total = ($rows | Measure-Object Count -Sum).Sum
            $encs  = ($rows | ForEach-Object { "$($_.Enc) x$($_.Count)" }) -join ', '
            $ev    = @($rows | ForEach-Object { "[$($_.Enc)] ...$($_.Sample)..." })
            if ($HighPatterns -contains $p) {
                Add-Finding detects high "Cheat string in game memory: $p" "$total occurrence(s) ($encs). Check the context below - chat messages or server text can contain these words too." $ev
            } else {
                Add-Finding suspicious medium "Suspicious string in game memory: $p" "$total occurrence(s) ($encs). Generic term - may be a legitimate mod, check context." $ev
            }
        }
        foreach ($f in $scanner.Flags) {
            Add-Finding detects high 'Manually mapped PE image in game memory' ("A full PE image (MZ/PE headers) sits in private executable memory at $($f.Addr) ({0:N0} KB). This is how manual-map / reflective injectors load code without a normal DLL load." -f ($f.Size / 1KB)) @("$($f.Addr)  size $($f.Size)")
        }
        if ($scanner.RwxCount -gt 0) {
            Add-Finding warnings low 'Private RWX memory regions present' ("{0} private read-write-execute region(s), {1:N1} MB. The JVM JIT code cache normally accounts for these, so this alone proves nothing." -f $scanner.RwxCount, ($scanner.RwxBytes / 1MB))
        }
        foreach ($jp in $scanner.JarPaths) {
            if ($jp -match '\\(libraries|runtime|assets|jre|jdk|java|jvm|cache|\.gradle|bin)\\' -or $jp -match '\\versions\\[^\\]+\\[^\\]+\.jar$' -or $jp -match 'Program Files' -or $jp -match 'lwjgl') { continue }
            Add-JarPath $jp 'memory'
        }
    }

    # ---------------- gather jars on disk
    Set-Status 'Collecting mod jars...'
    $inventory = New-Object System.Collections.ArrayList
    if (Test-Path -LiteralPath $modsDir) {
        foreach ($f in (Get-ChildItem -LiteralPath $modsDir -Recurse -Depth 1 -File -Force -ErrorAction SilentlyContinue)) {
            $isJar = $f.Extension -ieq '.jar'
            if (-not $isJar) {
                $magic = $null
                try { $fs = [IO.File]::OpenRead($f.FullName); $b = New-Object byte[] 4; [void]$fs.Read($b, 0, 4); $fs.Dispose(); $magic = $b } catch {}
                if ($magic -and $magic[0] -eq 0x50 -and $magic[1] -eq 0x4B -and $f.Length -gt 2KB) {
                    $sev = if ($f.Name -match '\.(disabled|off|old)$') { 'low' } else { 'high' }
                    $cat = if ($sev -eq 'low') { 'warnings' } else { 'bypass' }
                    Add-Finding $cat $sev "Archive hiding behind a non-.jar extension in mods: $($f.Name)" 'The file is a ZIP/JAR by its header but does not end in .jar. Renaming is a common trick to hide or re-enable a cheat jar quickly.' @($f.FullName)
                    Add-JarPath $f.FullName 'mods'
                }
            } else {
                Add-JarPath $f.FullName 'mods'
            }
            if ($f.Attributes -band ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System)) {
                Add-Finding bypass medium "Hidden/System file in mods folder: $($f.Name)" 'Mods are normally not hidden.' @($f.FullName)
            }
        }
    } else {
        Add-Finding warnings low 'Mods folder not found' "Looked in: $modsDir" @("gameDir: $gameDir")
    }

    # jars referenced in memory but not in mods dir
    $modsPrefix = ($modsDir.TrimEnd('\') + '\').ToLowerInvariant()
    foreach ($e in @($jarMap.Values | Where-Object { $_.Origin -eq 'memory' })) {
        $lp = $e.Path.ToLowerInvariant()
        $inMods = $lp.StartsWith($modsPrefix) -or ($lp -match '\\mods\\')
        $exists = Test-Path -LiteralPath $e.Path
        if (-not $exists) {
            if ($inMods -or $e.Path -match '\\(Downloads|Desktop|Temp|Documents|AppData)\\') {
                Add-Finding bypass high "Jar referenced by the game was deleted from disk: $(Split-Path $e.Path -Leaf)" 'The running game still holds this path in memory but the file no longer exists. Deleting a cheat jar after it loaded is a classic bypass. (Paths can also be stale from earlier sessions.)' @($e.Path)
            }
            $jarMap.Remove($lp)
        } elseif (-not $inMods) {
            Add-Finding bypass high "Jar loaded from outside the mods folder: $(Split-Path $e.Path -Leaf)" 'The game references a jar that is not in mods\ - cheats are often launched from Temp, Desktop, Downloads or a custom folder.' @($e.Path)
        }
    }

    # ---------------- hash + online lookup
    Set-Status 'Hashing jars...'
    $jars = New-Object System.Collections.ArrayList
    $n = 0
    foreach ($e in $jarMap.Values) {
        if ($n -ge 300) { break }
        if (-not (Test-Path -LiteralPath $e.Path)) { continue }
        $fi = Get-Item -LiteralPath $e.Path -Force -ErrorAction SilentlyContinue
        if (-not $fi) { continue }
        $n++
        $sha1 = ''; try { $sha1 = (Get-FileHash -LiteralPath $fi.FullName -Algorithm SHA1).Hash.ToLower() } catch {}
        [void]$jars.Add([pscustomobject]@{ Path = $fi.FullName; Name = $fi.Name; Size = $fi.Length; Modified = $fi.LastWriteTime
                                           Created = $fi.CreationTime; Sha1 = $sha1; Origin = $e.Origin; Source = 'unchecked'; SourceName = ''; Flags = @() })
    }

    $onlineOk = $false
    if ($Online -and $jars.Count -gt 0) {
        Set-Status 'Checking Modrinth...'
        try {
            $mr = Get-ModrinthInfo ([string[]]($jars | Where-Object { $_.Sha1 } | ForEach-Object { $_.Sha1 }))
            foreach ($j in $jars) { if ($j.Sha1 -and $mr.ContainsKey($j.Sha1)) { $j.Source = 'modrinth'; $j.SourceName = $mr[$j.Sha1] } else { $j.Source = 'unverified' } }
            $onlineOk = $true
        } catch {
            Add-Finding warnings medium 'Modrinth lookup failed' 'Could not reach api.modrinth.com - source of mods was not verified.' @($_.Exception.Message)
        }
        if ($onlineOk -and $CfKey) {
            Set-Status 'Checking CurseForge...'
            try {
                $fpMap = @{}
                foreach ($j in ($jars | Where-Object { $_.Source -eq 'unverified' -and $_.Size -lt 100MB })) {
                    $fpMap[$j.Sha1] = [Hasher]::Murmur2([IO.File]::ReadAllBytes($j.Path))
                }
                $cf = Get-CurseForgeInfo $fpMap $CfKey
                foreach ($j in $jars) { if ($j.Source -eq 'unverified' -and $cf.ContainsKey($j.Sha1)) { $j.Source = 'curseforge'; $j.SourceName = $cf[$j.Sha1] } }
            } catch {
                Add-Finding warnings medium 'CurseForge lookup failed' 'Check the API key / connection. Unverified jars below were only checked against Modrinth.' @($_.Exception.Message)
            }
        } elseif ($onlineOk) {
            Add-Finding warnings low 'CurseForge was not checked' 'No CurseForge API key supplied, so jars not on Modrinth could still be legitimate CurseForge files. Add a key in the GUI to check them.'
        }
    } elseif (-not $Online) {
        foreach ($j in $jars) { $j.Source = 'unchecked' }
    }

    # ---------------- deep analysis of everything not verified
    $cleanUnverified = New-Object System.Collections.ArrayList
    $i = 0
    foreach ($j in $jars) {
        $i++
        Set-Status ("Analyzing jars {0}/{1}: {2}" -f $i, $jars.Count, $j.Name)
        $flags = New-Object System.Collections.ArrayList
        if ($started -and ($j.Modified -gt $started -or $j.Created -gt $started) -and $j.Origin -ne 'javaagent') {
            [void]$flags.Add('changed-after-launch')
            if ($j.Source -notin @('modrinth', 'curseforge')) {
                Add-Finding bypass medium "Jar created/modified after the game launched: $($j.Name)" "Modified $($j.Modified). A jar swapped in after launch can differ from what is actually loaded." @($j.Path)
            }
        }
        if ($j.Origin -eq 'javaagent') { [void]$flags.Add('javaagent') }

        if ($j.Source -in @('modrinth', 'curseforge')) { $j.Flags = @($flags); continue }

        $info = Get-JarInfo -Path $j.Path
        if ($info.Error) {
            Add-Finding warnings medium "Could not open jar: $($j.Name)" 'Corrupt, locked or not a zip archive.' @($j.Path, $info.Error)
            $j.Flags = @($flags); continue
        }
        if (-not $j.SourceName -and $info.ModName) { $j.SourceName = "$($info.ModName) $($info.ModVer)".Trim() }

        $obf = ($info.Classes -ge 15) -and ((($info.Short / [Math]::Max(1, $info.Classes)) -gt 0.45) -or $info.Confusable -ge 8 -or $info.NonAscii -ge 5)
        if ($obf) { [void]$flags.Add('obfuscated') }
        if (-not $info.HasMeta) { [void]$flags.Add('no-mod-metadata') }

        $high = @($info.NameHits + $info.ContentHits | Where-Object { $_ -like 'HIGH:*' })
        $med  = @($info.NameHits + $info.ContentHits | Where-Object { $_ -like 'MED:*' })
        $ev   = @($j.Path, "SHA1: $($j.Sha1)", "Classes: $($info.Classes)  short-named: $($info.Short)  confusable: $($info.Confusable)  non-ASCII: $($info.NonAscii)")

        if ($high.Count) {
            [void]$flags.Add('cheat-strings')
            Add-Finding detects high "Cheat strings inside jar: $($j.Name)" 'Class names or class contents match known cheat module / client names.' ($ev + $high)
        }
        if ($info.Api -contains 'Discord webhook URL') {
            Add-Finding detects medium "Discord webhook URL inside jar: $($j.Name)" 'Mods that phone home to Discord webhooks can be loggers or reporting cheats.' $ev
        }
        if ($med.Count) {
            Add-Finding suspicious medium "Suspicious strings inside jar: $($j.Name)" 'Generic module-style names found in the jar.' ($ev + $med)
        }
        $injApis = @($info.Api | Where-Object { $_ -notlike 'crypto*' -and $_ -ne 'Discord webhook URL' -and $_ -ne 'ProcessBuilder' })
        $hasCrypto = $info.Api -contains 'crypto (string encryption?)'
        if ($obf) {
            $why = 'Class names are heavily shortened/confusable and the jar is not on Modrinth' + $(if ($CfKey) { '/CurseForge' } else { '' }) + '.'
            if ($hasCrypto) { $why += ' It also uses javax.crypto, which obfuscators use for string encryption.' }
            if ($injApis.Count) { $why += " Injection-style APIs: $($injApis -join ', ')." }
            Add-Finding bypass high "Obfuscated mod with no public source: $($j.Name)" $why $ev
        } elseif ($injApis.Count) {
            Add-Finding suspicious medium "Injection-style APIs in unverified jar: $($j.Name)" ("Uses: " + ($injApis -join ', ')) $ev
        }
        if (-not $info.HasMeta -and $j.Origin -eq 'mods') {
            Add-Finding suspicious medium "Jar in mods\ without mod metadata: $($j.Name)" 'No fabric.mod.json / mods.toml. A real mod normally has one - this may be a loader hook or a disguised payload.' $ev
        }
        if ($info.Nested.Count -gt 0 -and -not $info.HasMeta) {
            Add-Finding suspicious low "Nested jars inside metadata-less jar: $($j.Name)" 'Jars inside a jar can hide a payload.' ($ev + $info.Nested)
        }
        if (-not $high.Count -and -not $obf -and -not $med.Count -and $j.Source -eq 'unverified') {
            [void]$cleanUnverified.Add("$($j.Name)   [$($j.SourceName)]")
        }
        $j.Flags = @($flags)
    }
    if ($cleanUnverified.Count -gt 0) {
        Add-Finding warnings low "$($cleanUnverified.Count) mod(s) not found on Modrinth$(if ($CfKey) {' / CurseForge'}) (no cheat indicators)" 'Could be dev builds, GitHub releases, private/custom mods, or old versions. Ask where each came from.' @($cleanUnverified)
    }

    # ---------------- system integrity
    Set-Status 'Checking system integrity...'
    foreach ($svcName in 'EventLog', 'SysMain', 'PcaSvc', 'DPS') {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc -and ($svc.Status -ne 'Running' -or $svc.StartType -eq 'Disabled')) {
            Add-Finding integrity medium "Service not running: $svcName" "Status $($svc.Status), start type $($svc.StartType). Stopping logging/forensic services is a known cleanup step." @($svc.DisplayName)
        }
    }
    foreach ($ev in @(
        @{ Log = 'Security'; Id = 1102 }, @{ Log = 'System'; Id = 104 })) {
        $found = Get-WinEvent -FilterHashtable @{ LogName = $ev.Log; Id = $ev.Id } -MaxEvents 3 -ErrorAction SilentlyContinue
        foreach ($f in $found) { Add-Finding integrity high "Event log was cleared ($($ev.Log) log)" "Event $($f.Id) at $($f.TimeCreated)." @($f.Message -split "`n" | Select-Object -First 3) }
    }
    $tc = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4616; StartTime = (Get-Date).AddDays(-2) } -MaxEvents 20 -ErrorAction SilentlyContinue
    foreach ($t in $tc) {
        if ($t.Properties.Count -ge 8) {
            $procName = [string]$t.Properties[7].Value
            if ($procName -notmatch 'svchost\.exe$') {
                Add-Finding integrity medium 'System time was changed' "At $($t.TimeCreated) by $procName (previous: $($t.Properties[4].Value), new: $($t.Properties[5].Value)). Changing the clock can break timestamp-based checks." @($procName)
            }
        }
    }
    $pf = 'C:\Windows\Prefetch'
    if (Test-Path $pf) {
        $pfFiles = @(Get-ChildItem $pf -Filter *.pf -File -ErrorAction SilentlyContinue)
        if ($pfFiles.Count -eq 0 -and $isAdmin) {
            Add-Finding integrity medium 'Prefetch folder is empty' 'Prefetch is either disabled or was cleared.'
        }
        foreach ($p in ($pfFiles | Where-Object { $script:HighRe.IsMatch($_.Name) } | Select-Object -First 10)) {
            Add-Finding detects high "Prefetch entry with cheat-like name: $($p.Name)" "Last run $($p.LastWriteTime)." @($p.FullName)
        }
    }
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        $ex = @(); $ex += @($mp.ExclusionPath); $ex += @($mp.ExclusionProcess); $ex += @($mp.ExclusionExtension)
        $ex = @($ex | Where-Object { $_ })
        if ($ex.Count) { Add-Finding warnings medium 'Windows Defender exclusions configured' 'Cheat loaders are often placed in excluded folders.' $ex }
        foreach ($d in (Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-7) } | Select-Object -First 10)) {
            Add-Finding warnings medium "Defender detection in last 7 days" "$($d.InitialDetectionTime)" @($d.Resources)
        }
    } catch {}

    # ---------------- build report
    Set-Status 'Building report...'
    $modRows = foreach ($j in ($jars | Sort-Object Name)) {
        [ordered]@{
            name = $j.Name; path = $j.Path; size = $j.Size; modified = $j.Modified.ToString('yyyy-MM-dd HH:mm')
            sha1 = $j.Sha1; source = $j.Source; sourceName = $j.SourceName; origin = $j.Origin; flags = @($j.Flags)
        }
    }
    $data = [ordered]@{
        meta = [ordered]@{
            pid = $TargetPid; mode = 'full'; host = $env:COMPUTERNAME; user = $env:USERNAME; account = $acct; mcVersion = $mcVer
            gameDir = $gameDir; started = $(if ($started) { $started.ToString('yyyy-MM-dd HH:mm:ss') } else { '' })
            scanned = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); admin = $isAdmin; online = $onlineOk
            memoryMB = [int]($scanner.Scanned / 1MB)
        }
        events = @($script:Events)
        mods   = @($modRows)
    }
    $json = ($data | ConvertTo-Json -Depth 8 -Compress) -replace '</', '<\/'
    $html = $script:HtmlTemplate.Replace('__DATA__', $json)
    $out  = Join-Path $env:TEMP ("mcss-report-{0}-{1}.html" -f $TargetPid, (Get-Date -Format 'HHmmss'))
    [IO.File]::WriteAllText($out, $html, (New-Object Text.UTF8Encoding($true)))
    return $out
}

# =====================================================================
#  HTML report template
# =====================================================================
$script:HtmlTemplate = @'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>MCSS Report</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#06040d;--line:rgba(139,92,246,.45);--p:#8b5cf6;--b:#3b82f6;--tx:#ece9ff;--mut:#9a95c4}
*{box-sizing:border-box}
html,body{margin:0}
body{font-family:'Segoe UI',system-ui,sans-serif;color:var(--tx);min-height:100vh;
 background:radial-gradient(1100px 600px at 12% -10%,rgba(139,92,246,.25),transparent 60%),
 radial-gradient(900px 600px at 100% 0,rgba(59,130,246,.2),transparent 60%),var(--bg)}
#bg{position:fixed;inset:0;z-index:0;pointer-events:none}
.wrap{position:relative;z-index:1;display:grid;grid-template-columns:340px 1fr;gap:16px;padding:14px;align-items:start}
@media(max-width:900px){.wrap{grid-template-columns:1fr}}
.panel{background:linear-gradient(160deg,rgba(28,16,56,.82),rgba(12,10,32,.82));border:1px solid var(--line);border-radius:16px;
 box-shadow:0 0 40px rgba(139,92,246,.12),inset 0 0 30px rgba(59,130,246,.05);backdrop-filter:blur(6px)}
.side{padding:20px 16px}
.side h1{margin:0;font-size:19px}
.sub{color:var(--mut);font-size:12px;margin:8px 0 16px}
.cat{display:flex;align-items:center;gap:10px;width:100%;padding:13px 12px;margin-bottom:10px;color:var(--tx);font:inherit;font-size:13px;cursor:pointer;
 background:rgba(25,14,50,.6);border:1px solid rgba(139,92,246,.28);border-radius:12px;text-align:left;transition:.15s}
.cat:hover{border-color:var(--b);background:rgba(40,25,85,.6)}
.cat.active{border-color:var(--p);box-shadow:0 0 18px rgba(139,92,246,.35);background:rgba(55,30,110,.55)}
.dot{width:9px;height:9px;border-radius:50%;flex:none}
.cat .n{margin-left:auto;min-width:46px;text-align:center;padding:5px 0;border-radius:8px;font-weight:700;font-size:12px;
 background:rgba(15,8,34,.85);border:1px solid rgba(139,92,246,.4)}
.main{padding:20px 22px;min-height:160px}
.head{display:flex;justify-content:space-between;gap:14px;flex-wrap:wrap;margin-bottom:12px}
.head h2{margin:0;font-size:19px}
.pid{color:var(--mut);font-size:12px;text-align:right}
.meta{color:var(--mut);font-size:12px;line-height:1.7;margin-bottom:14px}
.meta b{color:#c4b5fd;font-weight:600}
input.q{width:100%;padding:10px 12px;margin-bottom:14px;color:var(--tx);font:inherit;font-size:13px;background:rgba(10,6,26,.8);
 border:1px solid rgba(139,92,246,.35);border-radius:10px;outline:none}
input.q:focus{border-color:var(--b)}
.card{border:1px solid rgba(139,92,246,.28);border-left:4px solid var(--p);border-radius:12px;padding:13px 15px;margin-bottom:12px;background:rgba(18,10,40,.7)}
.card.high{border-left-color:#ff4d6d}.card.medium{border-left-color:#fbbf24}.card.low{border-left-color:var(--b)}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.t{font-weight:600;font-size:14px;word-break:break-word}
.pill{font-size:10px;text-transform:uppercase;letter-spacing:.06em;padding:3px 8px;border-radius:999px;border:1px solid}
.pill.high{color:#ff8fa3;border-color:#ff4d6d}.pill.medium{color:#fcd34d;border-color:#fbbf24}.pill.low{color:#93c5fd;border-color:#3b82f6}
.tm{margin-left:auto;color:var(--mut);font-size:11px}
.d{color:#cfc8f5;font-size:13px;margin:8px 0;line-height:1.5}
pre{margin:8px 0 0;padding:10px 12px;border-radius:8px;overflow:auto;max-height:230px;font:12px/1.5 Consolas,monospace;color:#c4b5fd;
 background:rgba(6,4,18,.85);border:1px solid rgba(59,130,246,.25);white-space:pre-wrap;word-break:break-all}
.empty{padding:28px;text-align:center;color:var(--mut);font-size:13px}
.badge{font-size:11px;padding:3px 9px;border-radius:999px;border:1px solid}
.b-modrinth{color:#6ee7b7;border-color:#34d399}.b-curseforge{color:#fdba74;border-color:#fb923c}
.b-unverified{color:#fcd34d;border-color:#fbbf24}.b-unchecked{color:var(--mut);border-color:#6b6890}
.chip{font-size:10px;padding:2px 7px;border-radius:6px;background:rgba(255,77,109,.14);border:1px solid #ff4d6d;color:#ff9db0}
.path{color:var(--mut);font:11px Consolas,monospace;word-break:break-all;margin-top:6px}
.foot{padding:0 18px 22px;color:var(--mut);font-size:11px;position:relative;z-index:1;text-align:center}
</style></head><body>
<canvas id="bg"></canvas>
<div class="wrap">
  <aside class="panel side">
    <h1>Detection Results</h1>
    <div class="sub" id="sub"></div>
    <div id="cats"></div>
  </aside>
  <section class="panel main">
    <div class="head"><h2 id="title"></h2><div class="pid" id="pid"></div></div>
    <div class="meta" id="meta"></div>
    <input class="q" id="q" placeholder="Filter results...">
    <div id="list"></div>
  </section>
</div>
<div class="foot">MCSS report - findings are leads, not proof. Verify context before acting.</div>
<script id="data" type="application/json">__DATA__</script>
<script>
(function(){
var D=JSON.parse(document.getElementById('data').textContent);
var CATS=[
 {k:'detects',n:'Detects Logs',c:'#ff4d6d'},
 {k:'integrity',n:'System Integrity',c:'#34d399'},
 {k:'bypass',n:'Bypass Logs',c:'#a78bfa'},
 {k:'warnings',n:'Warnings Logs',c:'#fbbf24'},
 {k:'suspicious',n:'Suspicious Logs',c:'#60a5fa'},
 {k:'mods',n:'Mod Inventory',c:'#c084fc'}];
var sevRank={high:0,medium:1,low:2};
var events=[].concat(D.events||[]), mods=[].concat(D.mods||[]);
var cur='detects';
function el(t,c,x){var e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e}
function count(k){return k==='mods'?mods.length:events.filter(function(e){return e.cat===k}).length}
var evTotal=events.length;
document.getElementById('sub').textContent=evTotal+' events across 5 categories';
var M=D.meta;
document.getElementById('pid').textContent='PID '+M.pid+' \u2022 Scan '+M.mode;
var meta=document.getElementById('meta');
[['Account',M.account||'-'],['Version',M.mcVersion||'-'],['Game started',M.started||'-'],['Scanned',M.scanned],
 ['Memory read',M.memoryMB+' MB'],['Admin',M.admin?'yes':'no'],['Online check',M.online?'yes':'no'],['Game dir',M.gameDir]].forEach(function(p,i){
  if(i)meta.appendChild(document.createTextNode('   \u2022   '));
  var b=el('b',null,p[0]+': ');meta.appendChild(b);meta.appendChild(document.createTextNode(p[1]));});
var catsEl=document.getElementById('cats');
CATS.forEach(function(c){
  var b=el('button','cat'+(c.k===cur?' active':''));b.dataset.k=c.k;
  var d=el('span','dot');d.style.background=c.c;b.appendChild(d);
  b.appendChild(el('span',null,c.n));b.appendChild(el('span','n',String(count(c.k))));
  b.onclick=function(){cur=c.k;[].forEach.call(catsEl.children,function(x){x.classList.toggle('active',x.dataset.k===cur)});render()};
  catsEl.appendChild(b);});
var qEl=document.getElementById('q');qEl.oninput=render;
function render(){
  var c=CATS.filter(function(x){return x.k===cur})[0];
  document.getElementById('title').textContent=c.n;
  var list=document.getElementById('list');list.textContent='';
  var q=qEl.value.toLowerCase();
  if(cur==='mods'){
    var rows=mods.filter(function(m){return !q||JSON.stringify(m).toLowerCase().indexOf(q)>=0});
    if(!rows.length)return list.appendChild(el('div','empty','No jars analyzed.'));
    rows.forEach(function(m){
      var card=el('div','card');card.style.borderLeftColor={modrinth:'#34d399',curseforge:'#fb923c',unverified:'#fbbf24'}[m.source]||'#6b6890';
      var r=el('div','row');r.appendChild(el('span','t',m.name));
      var label={modrinth:'Modrinth',curseforge:'CurseForge',unverified:'Not on Modrinth/CF',unchecked:'Not checked'}[m.source]||m.source;
      r.appendChild(el('span','badge b-'+m.source,label));
      [].concat(m.flags||[]).forEach(function(f){r.appendChild(el('span','chip',f))});
      r.appendChild(el('span','tm',(m.size/1024).toFixed(0)+' KB \u2022 '+m.modified));card.appendChild(r);
      if(m.sourceName)card.appendChild(el('div','d',m.sourceName));
      card.appendChild(el('div','path','SHA1 '+m.sha1+'  \u2022  '+m.origin+'\n'+m.path));
      list.appendChild(card);});
    return;
  }
  var items=events.filter(function(e){return e.cat===cur&&(!q||JSON.stringify(e).toLowerCase().indexOf(q)>=0)})
    .sort(function(a,b){return sevRank[a.sev]-sevRank[b.sev]});
  if(!items.length)return list.appendChild(el('div','empty',cur==='integrity'||cur==='detects'?'Nothing found in this category.':'No events.'));
  items.forEach(function(e){
    var card=el('div','card '+e.sev);var r=el('div','row');
    r.appendChild(el('span','t',e.title));r.appendChild(el('span','pill '+e.sev,e.sev));r.appendChild(el('span','tm',e.time));card.appendChild(r);
    card.appendChild(el('div','d',e.detail));
    var ev=[].concat(e.evidence||[]);if(ev.length)card.appendChild(el('pre',null,ev.join('\n')));
    list.appendChild(card);});
}
render();
// animated background
var cv=document.getElementById('bg'),cx=cv.getContext('2d'),W,H,pts=[];
function size(){W=cv.width=innerWidth;H=cv.height=innerHeight}
size();addEventListener('resize',size);
for(var i=0;i<70;i++)pts.push({x:Math.random()*2000,y:Math.random()*1200,vx:(Math.random()-.5)*.25,vy:(Math.random()-.5)*.25});
(function tick(){cx.clearRect(0,0,W,H);
 pts.forEach(function(p){p.x+=p.vx;p.y+=p.vy;if(p.x<0||p.x>W)p.vx*=-1;if(p.y<0||p.y>H)p.vy*=-1;
  cx.fillStyle='rgba(167,139,250,.75)';cx.fillRect(p.x,p.y,2,2);});
 for(var a=0;a<pts.length;a++)for(var b=a+1;b<pts.length;b++){var dx=pts[a].x-pts[b].x,dy=pts[a].y-pts[b].y,d=dx*dx+dy*dy;
  if(d<22000){cx.strokeStyle='rgba('+(a%2?'96,165,250':'139,92,246')+','+(.16*(1-d/22000))+')';cx.beginPath();cx.moveTo(pts[a].x,pts[a].y);cx.lineTo(pts[b].x,pts[b].y);cx.stroke();}}
 requestAnimationFrame(tick)})();
})();
</script></body></html>
'@

# =====================================================================
#  GUI
# =====================================================================
[Windows.Forms.Application]::EnableVisualStyles()
$C = @{
    bg    = [Drawing.ColorTranslator]::FromHtml('#0b0818'); panel = [Drawing.ColorTranslator]::FromHtml('#140d2b')
    text  = [Drawing.ColorTranslator]::FromHtml('#ece9ff'); mut   = [Drawing.ColorTranslator]::FromHtml('#9a95c4')
    purp  = [Drawing.ColorTranslator]::FromHtml('#7c3aed'); blue  = [Drawing.ColorTranslator]::FromHtml('#3b82f6')
    light = [Drawing.ColorTranslator]::FromHtml('#c4b5fd')
}

$form = New-Object Windows.Forms.Form
$form.Text = 'MCSS - Minecraft Screenshare Tool'
$form.Size = New-Object Drawing.Size(860, 540)
$form.StartPosition = 'CenterScreen'
$form.BackColor = $C.bg; $form.ForeColor = $C.text
$form.Font = New-Object Drawing.Font('Segoe UI', 9.5)

function New-Label($text, $x, $y, $w, $h, $size, $color, [switch]$bold) {
    $l = New-Object Windows.Forms.Label
    $l.Text = $text; $l.Location = New-Object Drawing.Point($x, $y); $l.Size = New-Object Drawing.Size($w, $h)
    $style = if ($bold) { [Drawing.FontStyle]::Bold } else { [Drawing.FontStyle]::Regular }
    $l.Font = New-Object Drawing.Font('Segoe UI', $size, $style); $l.ForeColor = $color; $l.BackColor = [Drawing.Color]::Transparent
    $l
}
function New-Button($text, $x, $y, $w, $h, $color) {
    $b = New-Object Windows.Forms.Button
    $b.Text = $text; $b.Location = New-Object Drawing.Point($x, $y); $b.Size = New-Object Drawing.Size($w, $h)
    $b.FlatStyle = 'Flat'; $b.FlatAppearance.BorderSize = 0; $b.BackColor = $color; $b.ForeColor = [Drawing.Color]::White
    $b.Cursor = 'Hand'; $b.Font = New-Object Drawing.Font('Segoe UI', 10, [Drawing.FontStyle]::Bold)
    $b
}

$form.Controls.Add((New-Label 'MCSS' 20 14 300 34 20 $C.light -bold))
$form.Controls.Add((New-Label 'Select the running Minecraft process to scan (PID shown on the left).' 22 50 600 20 9.5 $C.mut))

$script:lv = New-Object Windows.Forms.ListView
$script:lv.Location = New-Object Drawing.Point(20, 80); $script:lv.Size = New-Object Drawing.Size(805, 270)
$script:lv.View = 'Details'; $script:lv.FullRowSelect = $true; $script:lv.MultiSelect = $false; $script:lv.HideSelection = $false
$script:lv.BackColor = $C.panel; $script:lv.ForeColor = $C.text; $script:lv.BorderStyle = 'FixedSingle'
[void]$script:lv.Columns.Add('PID', 80); [void]$script:lv.Columns.Add('Process', 90); [void]$script:lv.Columns.Add('Minecraft?', 90)
[void]$script:lv.Columns.Add('Version / Account', 260); [void]$script:lv.Columns.Add('Started', 90); [void]$script:lv.Columns.Add('Command line (start)', 270)
$form.Controls.Add($script:lv)

$script:chkOnline = New-Object Windows.Forms.CheckBox
$script:chkOnline.Text = 'Online source check (Modrinth / CurseForge) - sends jar hashes only'
$script:chkOnline.Location = New-Object Drawing.Point(22, 362); $script:chkOnline.Size = New-Object Drawing.Size(520, 24)
$script:chkOnline.Checked = $true; $script:chkOnline.ForeColor = $C.text
$form.Controls.Add($script:chkOnline)

$form.Controls.Add((New-Label 'CurseForge API key (optional):' 22 396 190 22 9.5 $C.mut))
$script:txtKey = New-Object Windows.Forms.TextBox
$script:txtKey.Location = New-Object Drawing.Point(215, 393); $script:txtKey.Size = New-Object Drawing.Size(360, 24)
$script:txtKey.BackColor = $C.panel; $script:txtKey.ForeColor = $C.text; $script:txtKey.BorderStyle = 'FixedSingle'
$script:txtKey.UseSystemPasswordChar = $true; $script:txtKey.Text = [string]$env:MCSS_CF_KEY
$form.Controls.Add($script:txtKey)

$btnRefresh = New-Button 'Refresh' 20 435 120 40 $C.blue
$script:btnScan = New-Button 'Scan selected process' 150 435 230 40 $C.purp
$form.Controls.Add($btnRefresh); $form.Controls.Add($script:btnScan)

$script:statusLabel = New-Label 'Ready.' 400 445 430 24 9.5 $C.light
$form.Controls.Add($script:statusLabel)

$isAdminNow = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdminNow) {
    $form.Controls.Add((New-Label 'Not elevated - run PowerShell as Administrator for memory access and a full scan.' 22 482 700 20 9 ([Drawing.Color]::FromArgb(251, 191, 36))))
}

function Update-ProcessList {
    $script:lv.Items.Clear()
    $rows = foreach ($p in (Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'")) {
        $cmd = [string]$p.CommandLine
        $isMc = $cmd -match 'net\.minecraft|--gameDir|minecraftforge|fabricmc|quilt|cpw\.mods|--assetsDir|KnotClient|net\.neoforged'
        $ver = ''; if ($cmd -match '--version\s+"?([^\s"]+)')  { $ver  = $Matches[1] }
        $usr = ''; if ($cmd -match '--username\s+"?([^\s"]+)') { $usr  = $Matches[1] }
        $st  = ''; try { $st = (Get-Process -Id $p.ProcessId -ErrorAction Stop).StartTime.ToString('HH:mm:ss') } catch {}
        [pscustomobject]@{ Pid = [int]$p.ProcessId; Name = $p.Name; Mc = $isMc; Info = ("$ver $usr").Trim(); Started = $st; Cmd = $cmd }
    }
    $first = $true
    foreach ($r in ($rows | Sort-Object @{ Expression = 'Mc'; Descending = $true }, Pid)) {
        $it = New-Object Windows.Forms.ListViewItem([string]$r.Pid)
        [void]$it.SubItems.Add($r.Name)
        [void]$it.SubItems.Add($(if ($r.Mc) { 'Yes' } else { 'No' }))
        [void]$it.SubItems.Add($r.Info)
        [void]$it.SubItems.Add($r.Started)
        $c = [string]$r.Cmd; if ($c.Length -gt 140) { $c = $c.Substring(0, 140) + '...' }
        [void]$it.SubItems.Add($c)
        $it.ForeColor = if ($r.Mc) { $C.light } else { $C.mut }
        [void]$script:lv.Items.Add($it)
        if ($first -and $r.Mc) { $it.Selected = $true; $first = $false }
    }
    if ($script:lv.Items.Count -eq 0) { Set-Status 'No javaw.exe / java.exe found. Start Minecraft, then click Refresh.' }
    else { Set-Status "$($script:lv.Items.Count) Java process(es) found." }
}

$btnRefresh.Add_Click({ Update-ProcessList })
$script:btnScan.Add_Click({
    if ($script:lv.SelectedItems.Count -eq 0) {
        [void][Windows.Forms.MessageBox]::Show('Select a process first.', 'MCSS'); return
    }
    $target = [int]$script:lv.SelectedItems[0].Text
    $script:btnScan.Enabled = $false
    try {
        $report = Invoke-McScan -TargetPid $target -Online $script:chkOnline.Checked -CfKey $script:txtKey.Text.Trim()
        Set-Status "Done - report: $report"
        Start-Process $report
    } catch {
        [void][Windows.Forms.MessageBox]::Show("Scan failed:`n$($_.Exception.Message)", 'MCSS', 'OK', 'Error')
        Set-Status 'Scan failed.'
    } finally { $script:btnScan.Enabled = $true }
})

Update-ProcessList
[void]$form.ShowDialog()
