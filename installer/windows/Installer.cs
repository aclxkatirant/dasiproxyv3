// dasiiproxy Windows installer. The project files are embedded as a zip
// resource ("payload.zip", built by build.ps1), so no git/npm/pm2 is needed.
//
//   dasiiproxy-setup.exe              install or update
//   dasiiproxy-setup.exe /uninstall   remove code + service (data is kept)
//   dasiiproxy-setup.exe /extract DIR only unpack the payload (testing)
//
// Layout: code in C:\Program Files\dasiiproxy (its inherited ACLs already let
// only Administrators/SYSTEM write and Users read, so no icacls is needed),
// data in C:\ProgramData\dasiiproxy (never deleted), backups next to it. The
// service is a SYSTEM scheduled task started at boot that restarts node.
// ACL grants use SIDs, never names: names fail on localized Windows and on
// domain accounts ("No mapping between account names and security IDs").
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

class Installer
{
    const string TaskName = "dasiiproxy";
    const int MinNode = 22;
    static readonly string CodeDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dasiiproxy");
    // Older installs (install.ps1) put the code here; they are migrated once.
    static readonly string OldCodeDir = @"C:\dasiiproxy";
    static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    static readonly string DataDir = Path.Combine(ProgramData, "dasiiproxy");
    static readonly string BackupDir = Path.Combine(ProgramData, "dasiiproxy-backups");
    static readonly string[] LegacyState = { "config.json", "secrets.json", "vhosts.json", "blacklist.json", "dpsessions.json", "visit_stats.json", "priority_sites.json" };

    class InstallError : Exception { public InstallError(string m) : base(m) { } }

    static void Step(string s) { Console.ForegroundColor = ConsoleColor.Cyan; Console.WriteLine("\n> " + s); Console.ResetColor(); }
    static void Ok(string s) { Console.ForegroundColor = ConsoleColor.Green; Console.WriteLine(s); Console.ResetColor(); }
    static void Warn(string s) { Console.ForegroundColor = ConsoleColor.Yellow; Console.WriteLine(s); Console.ResetColor(); }

    static void Pause()
    {
        if (Console.IsInputRedirected) return;
        Console.WriteLine("\nKapatmak icin bir tusa basin...");
        Console.ReadKey(true);
    }

    static bool Confirm(string q)
    {
        Console.Write(q + " (e/H): ");
        string a = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();
        return a == "e" || a == "evet" || a == "y" || a == "yes";
    }

    // Runs a process sharing this console; returns its exit code.
    static int Run(string file, string args, string dataDirEnv = null)
    {
        var psi = new ProcessStartInfo(file, args) { UseShellExecute = false };
        if (dataDirEnv != null) psi.EnvironmentVariables["DASIIPROXY_DATA_DIR"] = dataDirEnv;
        using (var p = Process.Start(psi)) { p.WaitForExit(); return p.ExitCode; }
    }

    static string Capture(string file, string args)
    {
        var psi = new ProcessStartInfo(file, args) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        using (var p = Process.Start(psi)) { string o = p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit(); return p.ExitCode == 0 ? o.Trim() : null; }
    }

    static int PowerShell(string script)
    {
        string enc = Convert.ToBase64String(Encoding.Unicode.GetBytes("$ErrorActionPreference='Stop'; " + script));
        return Run("powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + enc);
    }

    // ---- Node.js -------------------------------------------------------

    static string FindNode()
    {
        string[] candidates = {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "nodejs", "node.exe"),
            @"C:\Program Files\nodejs\node.exe",
        };
        foreach (var c in candidates) if (File.Exists(c)) return c;
        string where = null;
        try { where = Capture("where.exe", "node"); } catch { }
        if (!string.IsNullOrEmpty(where)) return where.Split('\n')[0].Trim();
        return null;
    }

    static int NodeMajor(string node)
    {
        string v = null;
        try { v = Capture(node, "-p \"process.versions.node.split('.')[0]\""); } catch { }
        int m;
        return int.TryParse(v, out m) ? m : 0;
    }

    static string EnsureNode()
    {
        string node = FindNode();
        if (node != null && NodeMajor(node) >= MinNode) return node;
        Warn(node == null ? "Node.js bulunamadi." : "Node.js surumu eski (en az v" + MinNode + " gerekli).");
        if (!Confirm("Node.js LTS winget ile kurulsun mu?"))
            throw new InstallError("Node.js " + MinNode + "+ gerekli. https://nodejs.org adresinden kurup tekrar deneyin.");
        int code = Run("winget.exe", "install --id OpenJS.NodeJS.LTS -e --silent --accept-package-agreements --accept-source-agreements");
        node = FindNode();
        if (node == null || NodeMajor(node) < MinNode)
            throw new InstallError("Node.js kurulamadi (winget cikis kodu " + code + "). https://nodejs.org adresinden elle kurun.");
        return node;
    }

    // ---- Files ---------------------------------------------------------

    static void Extract(string target)
    {
        Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip");
        if (s == null) throw new InstallError("Kurulum paketi exe icinde yok (build.ps1 ile derleyin).");
        string root = Path.GetFullPath(target).TrimEnd('\\') + "\\";
        int n = 0;
        using (s)
        using (var zip = new ZipArchive(s, ZipArchiveMode.Read))
        {
            foreach (var e in zip.Entries)
            {
                string dest = Path.GetFullPath(Path.Combine(root, e.FullName.Replace('/', '\\')));
                if (!dest.StartsWith(root, StringComparison.OrdinalIgnoreCase)) continue; // zip-slip guard
                if (e.FullName.EndsWith("/")) { Directory.CreateDirectory(dest); continue; }
                Directory.CreateDirectory(Path.GetDirectoryName(dest));
                using (var src = e.Open())
                using (var dst = File.Create(dest)) src.CopyTo(dst);
                n++;
            }
        }
        Console.WriteLine(n + " dosya acildi.");
    }

    static void BackupData()
    {
        if (!Directory.Exists(DataDir) || Directory.GetFileSystemEntries(DataDir).Length == 0) return;
        Directory.CreateDirectory(BackupDir);
        string zip = Path.Combine(BackupDir, "data-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".zip");
        try
        {
            using (var fs = File.Create(zip))
            using (var a = new ZipArchive(fs, ZipArchiveMode.Create))
            {
                foreach (var f in Directory.GetFiles(DataDir, "*", SearchOption.AllDirectories))
                {
                    string rel = f.Substring(DataDir.Length + 1);
                    if (rel.StartsWith("logs\\", StringComparison.OrdinalIgnoreCase)) continue;
                    try
                    {
                        var entry = a.CreateEntry(rel.Replace('\\', '/'));
                        using (var src = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                        using (var dst = entry.Open()) src.CopyTo(dst);
                    }
                    catch (IOException) { }
                }
            }
            Console.WriteLine("Veriler yedeklendi: " + zip);
        }
        catch (Exception e) { Warn("Yedek alinamadi: " + e.Message); }
    }

    static void PrepareData()
    {
        Directory.CreateDirectory(Path.Combine(DataDir, "logs"));
        // Only Administrators, SYSTEM and the installing user may read the
        // data dir. The user is granted by SID (see header).
        string me = WindowsIdentity.GetCurrent().User.Value;
        int acl = Run("icacls.exe", "\"" + DataDir + "\" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F *" + me + ":(OI)(CI)F /T /C /Q");
        if (acl != 0) Warn("Veri dizini izinleri tam ayarlanamadi (icacls " + acl + "); kurulum devam ediyor.");
        // v2 kept state next to the code; older v3 used C:\dasiiproxy.
        foreach (var dir in new[] { CodeDir, OldCodeDir })
            foreach (var f in LegacyState)
            {
                string src = Path.Combine(dir, f), dst = Path.Combine(DataDir, f);
                if (File.Exists(src) && !File.Exists(dst)) File.Move(src, dst);
            }
        string cfg = Path.Combine(DataDir, "config.json");
        if (!File.Exists(cfg)) File.Copy(Path.Combine(CodeDir, "config.example.json"), cfg);
    }

    static bool PasswordSet()
    {
        string s = Path.Combine(DataDir, "secrets.json");
        return File.Exists(s) && Regex.IsMatch(File.ReadAllText(s), "\"dashboardPasswordHash\"\\s*:\\s*\"[^\"]+\"");
    }

    static int DashboardPort()
    {
        try
        {
            var m = Regex.Match(File.ReadAllText(Path.Combine(DataDir, "config.json")), "\"dashboardPort\"\\s*:\\s*(\\d+)");
            if (m.Success) return int.Parse(m.Groups[1].Value);
        }
        catch { }
        return 8081;
    }

    // ---- Service -------------------------------------------------------

    static void StopService()
    {
        try { Capture("schtasks.exe", "/End /TN " + TaskName); } catch { }
        // The task ends cmd.exe; make sure the node child is gone too (also
        // a PM2-run node from an old C:\dasiiproxy install).
        PowerShell("Get-CimInstance Win32_Process -Filter \"Name='node.exe'\" | Where-Object { $_.CommandLine -like '*" + CodeDir + "\\server.js*' -or $_.CommandLine -like '*" + OldCodeDir + "\\server.js*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }");
        Thread.Sleep(1000);
    }

    static void InstallService(string node)
    {
        string runner = Path.Combine(CodeDir, "dasiiproxy-run.cmd");
        File.WriteAllText(runner,
            "@echo off\r\n" +
            "set \"DASIIPROXY_DATA_DIR=" + DataDir + "\"\r\n" +
            "set \"NODE_ENV=production\"\r\n" +
            "cd /d \"" + CodeDir + "\"\r\n" +
            "\"" + node + "\" \"" + Path.Combine(CodeDir, "server.js") + "\" >> \"" + Path.Combine(DataDir, "logs", "service.log") + "\" 2>&1\r\n",
            new UTF8Encoding(false));
        string ps =
            "$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c \"\"" + runner + "\"\"';" +
            "$t = New-ScheduledTaskTrigger -AtStartup;" +
            "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;" +
            "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable;" +
            "Register-ScheduledTask -TaskName '" + TaskName + "' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null;" +
            "Start-ScheduledTask -TaskName '" + TaskName + "'";
        if (PowerShell(ps) != 0) throw new InstallError("Windows gorevi olusturulamadi.");
    }

    // An install.ps1 setup ran from C:\dasiiproxy under PM2; drop that PM2
    // entry so it does not start a second copy at boot. The old code dir is
    // left in place for the user to delete (it may hold their own files).
    static void RetireOldInstall()
    {
        if (!File.Exists(Path.Combine(OldCodeDir, "server.js"))) return;
        try { Capture("cmd.exe", "/c pm2 delete dasiiproxy && pm2 save"); } catch { }
        Warn("Eski kurulum (" + OldCodeDir + ") devre disi birakildi; isterseniz silebilirsiniz.");
    }

    static bool WaitHealthy(int port)
    {
        for (int i = 0; i < 30; i++)
        {
            try
            {
                var req = (HttpWebRequest)WebRequest.Create("http://127.0.0.1:" + port + "/api/setup");
                req.Timeout = 1000;
                using (req.GetResponse()) return true;
            }
            catch (WebException e) { if (e.Response != null) return true; }
            catch { }
            Thread.Sleep(1000);
        }
        return false;
    }

    // ---- Commands ------------------------------------------------------

    static void Install()
    {
        bool update = File.Exists(Path.Combine(CodeDir, "server.js")) || File.Exists(Path.Combine(OldCodeDir, "server.js"));
        Console.WriteLine("  kip:         " + (update ? "guncelleme" : "yeni kurulum"));
        Console.WriteLine("  kod dizini:  " + CodeDir);
        Console.WriteLine("  veri dizini: " + DataDir + " (korunur, silinmez)");
        if (!Confirm("\nDevam edilsin mi?")) { Console.WriteLine("Iptal edildi."); return; }

        Step("Node.js kontrol ediliyor");
        string node = EnsureNode();
        Console.WriteLine(node + " (v" + NodeMajor(node) + ")");

        if (update)
        {
            Step("Calisan servis durduruluyor");
            StopService();
            BackupData();
        }

        Step("Dosyalar kopyalaniyor");
        Directory.CreateDirectory(CodeDir);
        // Program Files ACLs are inherited as-is; no icacls on the code dir.
        Extract(CodeDir);

        Step("Veri dizini hazirlaniyor");
        PrepareData();

        if (!PasswordSet())
        {
            Step("Yapilandirma sihirbazi");
            int code = Run(node, "\"" + Path.Combine(CodeDir, "setup.js") + "\"", DataDir);
            if (code != 0) throw new InstallError("Yapilandirma sihirbazi basarisiz oldu (cikis kodu " + code + ").");
            if (!PasswordSet()) Warn("Panel sifresi ayarlanmadi; panel ilk acilista kurulum ekranini gosterecek.");
            try { File.Delete(Path.Combine(DataDir, "setup-token")); } catch { }
        }

        Step("Servis kuruluyor (Windows gorevi, acilista otomatik baslar)");
        InstallService(node);
        RetireOldInstall();

        int port = DashboardPort();
        Step("Servis baslatiliyor");
        if (!WaitHealthy(port))
            throw new InstallError("Servis baslamadi. Ayrinti: " + Path.Combine(DataDir, "logs", "service.log"));

        Ok("\n--- Kurulum tamamlandi ---");
        string url = "http://127.0.0.1:" + port;
        Console.WriteLine("Panel: " + url + " (yalnizca bu bilgisayardan).");
        Console.WriteLine("Guvenlik: 80/443 portlarini yalnizca Cloudflare IP araliklarina acin (docs/security.md).");
        Console.WriteLine("Kaldirmak icin: dasiiproxy-setup.exe /uninstall");
        try { Process.Start(url); } catch { }
    }

    static void Uninstall()
    {
        Console.WriteLine("Kod (" + CodeDir + ") ve servis kaldirilacak. Veriler (" + DataDir + ") korunur.");
        if (!Confirm("Devam edilsin mi?")) { Console.WriteLine("Iptal edildi."); return; }
        Step("Servis durduruluyor");
        StopService();
        PowerShell("Unregister-ScheduledTask -TaskName '" + TaskName + "' -Confirm:$false -ErrorAction SilentlyContinue");
        Step("Dosyalar siliniyor");
        if (Directory.Exists(CodeDir)) Directory.Delete(CodeDir, true);
        Ok("Kaldirildi. Verileri de silmek isterseniz: " + DataDir);
    }

    static int Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        Console.Title = "dasiiproxy kurulum";
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("--- dasiiproxy kurulumu ---");
        Console.ResetColor();
        try
        {
            if (args.Length >= 2 && args[0] == "/extract") { Extract(args[1]); return 0; }
            if (args.Length >= 1 && (args[0] == "/uninstall" || args[0] == "/kaldir")) Uninstall();
            else Install();
            Pause();
            return 0;
        }
        catch (Exception e)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("\nHata: " + e.Message);
            Console.ResetColor();
            Pause();
            return 1;
        }
    }
}
