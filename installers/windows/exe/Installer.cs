// dasiiproxy Windows installer. The project files are embedded as a zip
// resource ("payload.zip", built by build.ps1), so no git/npm/pm2 is needed.
//
//   dasiiproxy-setup.exe              install or update
//   dasiiproxy-setup.exe /uninstall   remove code + service (data is kept)
//   dasiiproxy-setup.exe /extract DIR only unpack the payload (testing)
//   /yes (or DASIIPROXY_YES=1)        answer the questions with yes
// Exit codes: 0 done, 1 error, 2 cancelled.
//
// Layout: code in C:\Program Files\dasiiproxy (its inherited ACLs already let
// only Administrators/SYSTEM write and Users read, so no icacls is needed),
// data in C:\ProgramData\dasiiproxy (never deleted), backups next to it. The
// service is a SYSTEM scheduled task started at boot that restarts node.
// ACL grants use SIDs, never names: names fail on localized Windows and on
// domain accounts ("No mapping between account names and security IDs").
//
// The installer runs elevated and the service as SYSTEM, so:
// - System tools are started by full path from System32, with System32 as
//   the working directory: a bare name would also be looked up next to the
//   exe (usually Downloads) and in the current directory.
// - node.exe must sit in a folder only administrators can write.
// - The data and backup dirs are taken over (owner Administrators, ACL
//   reset to Administrators + SYSTEM only): any user may create a folder in
//   ProgramData first and would otherwise keep control of it, and the data
//   dir holds the secrets and the plugins the SYSTEM service loads.
// - State from an old C:\dasiiproxy is only taken when no one but
//   administrators can write that folder and each file (any user may create
//   C:\dasiiproxy), and it is copied, so it gets the data dir's ACL.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Security.AccessControl;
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

    static readonly string Sys = Environment.SystemDirectory;
    static readonly string PowerShellExe = Path.Combine(Sys, @"WindowsPowerShell\v1.0\powershell.exe");
    // Administrators, SYSTEM, TrustedInstaller.
    static readonly string[] AdminSids = { "S-1-5-32-544", "S-1-5-18", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" };
    const FileSystemRights WriteRights = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes |
        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.WriteAttributes | FileSystemRights.Delete |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
    const int GenericWriteOrAll = 0x40000000 | 0x10000000;

    static bool AssumeYes;

    class InstallError : Exception { public InstallError(string m) : base(m) { } }

    static void Step(string s) { Console.ForegroundColor = ConsoleColor.Cyan; Console.WriteLine("\n> " + s); Console.ResetColor(); }
    static void Ok(string s) { Console.ForegroundColor = ConsoleColor.Green; Console.WriteLine(s); Console.ResetColor(); }
    static void Warn(string s) { Console.ForegroundColor = ConsoleColor.Yellow; Console.WriteLine(s); Console.ResetColor(); }

    static void Pause()
    {
        if (AssumeYes || Console.IsInputRedirected) return;
        Console.WriteLine("\nKapatmak icin bir tusa basin...");
        Console.ReadKey(true);
    }

    static bool Confirm(string q)
    {
        if (AssumeYes) { Console.WriteLine(q + " (e/H): e"); return true; }
        Console.Write(q + " (e/H): ");
        string a = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();
        return a == "e" || a == "evet" || a == "y" || a == "yes";
    }

    static ProcessStartInfo Start(string file, string args)
    {
        // A full path is never searched for, and System32 as the working
        // directory keeps the current directory out of any later lookup.
        return new ProcessStartInfo(file, args) { UseShellExecute = false, WorkingDirectory = Sys };
    }

    // Runs a process sharing this console; returns its exit code.
    static int Run(string file, string args, string dataDirEnv = null)
    {
        var psi = Start(file, args);
        if (dataDirEnv != null) psi.EnvironmentVariables["DASIIPROXY_DATA_DIR"] = dataDirEnv;
        using (var p = Process.Start(psi)) { p.WaitForExit(); return p.ExitCode; }
    }

    static string Capture(string file, string args)
    {
        var psi = Start(file, args);
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        psi.CreateNoWindow = true;
        using (var p = Process.Start(psi)) { string o = p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit(); return p.ExitCode == 0 ? o.Trim() : null; }
    }

    static int PowerShell(string script)
    {
        string enc = Convert.ToBase64String(Encoding.Unicode.GetBytes("$ErrorActionPreference='Stop'; " + script));
        return Run(PowerShellExe, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + enc);
    }

    static int Icacls(string args) { return Run(Path.Combine(Sys, "icacls.exe"), args); }

    // ---- ACLs ------------------------------------------------------------

    // True when $path is not a reparse point, is owned by Administrators,
    // SYSTEM, TrustedInstaller or extraSid, and nobody else may write,
    // delete or re-permission it (inherit-only entries do not apply to the
    // object itself). The same check as Test-AdminOnly in install.ps1.
    static bool AdminOnly(string path, string extraSid)
    {
        bool dir = Directory.Exists(path);
        if (!dir && !File.Exists(path)) return false;
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return false;
        var trusted = new List<string>(AdminSids);
        if (extraSid != null) trusted.Add(extraSid);
        FileSystemSecurity sec = dir ? (FileSystemSecurity)Directory.GetAccessControl(path) : File.GetAccessControl(path);
        var owner = sec.GetOwner(typeof(SecurityIdentifier));
        if (owner == null || !trusted.Contains(owner.Value)) return false;
        foreach (FileSystemAccessRule r in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (r.AccessControlType != AccessControlType.Allow) continue;
            if ((r.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
            int bits = (int)r.FileSystemRights;
            bool writes = (bits & (int)WriteRights) != 0 || (bits & GenericWriteOrAll) != 0;
            if (writes && !trusted.Contains(r.IdentityReference.Value)) return false;
        }
        return true;
    }

    // AdminOnly for dir and every file and folder below it (junctions and
    // symlinks fail AdminOnly, so none is followed).
    static bool TreeAdminOnly(string dir, string me)
    {
        if (!AdminOnly(dir, me)) return false;
        var stack = new Stack<string>();
        stack.Push(dir);
        while (stack.Count > 0)
            foreach (var e in Directory.GetFileSystemEntries(stack.Pop()))
            {
                if (!AdminOnly(e, me)) return false;
                if ((File.GetAttributes(e) & FileAttributes.Directory) != 0) stack.Push(e);
            }
        return true;
    }

    // Creates dir with a protected ACL (Administrators and SYSTEM only) in
    // one step: a folder created plainly in ProgramData inherits "Users may
    // create files" and could be filled before its ACL is set.
    static void CreateAdminDir(string dir)
    {
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { "S-1-5-32-544", "S-1-5-18" })
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        Directory.CreateDirectory(dir, sec);
    }

    // An existing data or backup dir is used only when it and everything in
    // it are already admin-only, with no junction or symlink (see SecureDir).
    static void RequireSafeExisting(string dir, string me)
    {
        if (!Directory.Exists(dir) && !File.Exists(dir)) return;
        if (!TreeAdminOnly(dir, me))
            throw new InstallError(dir + " onceden olusturulmus ve yalnizca yoneticilerin yazabildigi bir klasor degil (ya da icinde baglanti var); icerigine guvenilmedi, kurulum durduruldu. Klasoru inceleyip silin ya da tasiyin, sonra tekrar deneyin.");
    }

    // Creates dir, or accepts an existing one only when it is already
    // admin-only with no junction or symlink inside: any user may create a
    // folder in ProgramData first and fill it (plugins/, config.json), and
    // taking it over would keep those files for the SYSTEM service. A dir
    // this run creates must be ours and empty (nobody slipped in between).
    // Then: owner Administrators, explicit entries removed, only
    // Administrators and SYSTEM, inherited by everything inside (which also
    // repairs files an older install left with an empty ACL). Fails closed.
    static void SecureDir(string dir)
    {
        string me = WindowsIdentity.GetCurrent().User.Value;
        if (Directory.Exists(dir) || File.Exists(dir)) RequireSafeExisting(dir, me);
        else
        {
            CreateAdminDir(dir);
            string owner = Directory.GetAccessControl(dir).GetOwner(typeof(SecurityIdentifier)).Value;
            if ((owner != me && Array.IndexOf(AdminSids, owner) < 0) || Directory.GetFileSystemEntries(dir).Length > 0)
                throw new InstallError(dir + " olusturulurken baska biri tarafindan degistirildi; kurulum durduruldu.");
        }
        string q = "\"" + dir + "\"";
        Icacls(q + " /setowner *S-1-5-32-544 /T /C /Q");
        Icacls(q + " /reset /C /Q");
        Icacls(q + " /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F /C /Q");
        // Everything inside inherits the dir's entries. Never /inheritance:r
        // with /T: it strips the inherited entries of every file and an
        // (OI)(CI) grant does not apply to a file, which leaves files with an
        // empty ACL (the service could no longer read its own config).
        Icacls("\"" + Path.Combine(dir, "*") + "\" /reset /T /C /Q");
        if (!AdminOnly(dir, null))
            throw new InstallError(dir + " yalnizca yoneticilerin yazabildigi hale getirilemedi; kurulum durduruldu.");
    }

    // ---- Node.js -------------------------------------------------------

    // node.exe runs as SYSTEM, so only a copy in a folder that only
    // administrators can write is used (the Program Files install of the
    // official MSI). A node found on PATH (nvm, volta) may sit in a
    // user-writable folder and is not taken.
    static string FindNode()
    {
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string node = Path.Combine(pf, "nodejs", "node.exe");
        if (!File.Exists(node)) return null;
        if (!AdminOnly(node, null) || !AdminOnly(Path.GetDirectoryName(node), null))
            throw new InstallError(node + " yalnizca yoneticilerin yazabildigi bir klasorde degil; servis SYSTEM olarak calisacagi icin kullanilmadi.");
        return node;
    }

    static int NodeMajor(string node)
    {
        string v = null;
        try { v = Capture(node, "-p \"process.versions.node.split('.')[0]\""); } catch { }
        int m;
        return int.TryParse(v, out m) ? m : 0;
    }

    // Node.js is not installed from here: winget lives in the user's profile
    // (user-writable) and must not run elevated.
    static string EnsureNode()
    {
        string node = FindNode();
        if (node != null && NodeMajor(node) >= MinNode) return node;
        throw new InstallError((node == null ? "Node.js bulunamadi (Program Files\\nodejs). " : "Node.js surumu eski. ") +
            "Node.js " + MinNode + "+ LTS'i https://nodejs.org adresindeki Windows kurulum dosyasiyla (.msi) kurup tekrar deneyin.");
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
        try
        {
            // The backup holds secrets.json: same ACL as the data dir.
            SecureDir(BackupDir);
            string zip = Path.Combine(BackupDir, "data-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".zip");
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

    static void PrepareData(bool oldTrusted)
    {
        // Only Administrators and SYSTEM (the service) may read or change the
        // data dir: it holds secrets and plugins the SYSTEM service loads.
        SecureDir(DataDir);
        Directory.CreateDirectory(Path.Combine(DataDir, "logs"));
        string me = WindowsIdentity.GetCurrent().User.Value;
        // v2 kept state next to the code; older v3 used C:\dasiiproxy. Files
        // are copied (they take the data dir's ACL), then removed.
        var dirs = new List<string> { CodeDir };
        if (oldTrusted) dirs.Add(OldCodeDir);
        foreach (var dir in dirs)
            foreach (var f in LegacyState)
            {
                string src = Path.Combine(dir, f), dst = Path.Combine(DataDir, f);
                if (!File.Exists(src) || File.Exists(dst)) continue;
                if (dir == OldCodeDir && !AdminOnly(src, me)) { Warn(src + " baska kullanicilarca degistirilebiliyor; tasinmadi."); continue; }
                File.Copy(src, dst);
                File.Delete(src);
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
        try { Capture(Path.Combine(Sys, "schtasks.exe"), "/End /TN " + TaskName); } catch { }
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
            "$a = New-ScheduledTaskAction -Execute '" + Path.Combine(Sys, "cmd.exe") + "' -Argument '/c \"\"" + runner + "\"\"';" +
            "$t = New-ScheduledTaskTrigger -AtStartup;" +
            "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;" +
            "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable;" +
            "Register-ScheduledTask -TaskName '" + TaskName + "' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null;" +
            "Start-ScheduledTask -TaskName '" + TaskName + "'";
        if (PowerShell(ps) != 0) throw new InstallError("Windows gorevi olusturulamadi.");
    }

    // Update agent (docs/updates.md): a SYSTEM scheduled task that looks
    // every minute for a request the dashboard wrote into the data dir and
    // then builds and runs the installer of that release tag. Registered
    // only when missing or changed: the agent runs this installer itself,
    // and replacing its own task mid-run could stop it.
    const string UpdateTaskName = "dasiiproxy-update";
    static void InstallUpdateAgent()
    {
        string agent = Path.Combine(CodeDir, @"installers\windows\update-agent.ps1");
        if (!File.Exists(agent)) return;
        string args = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + agent + "\" -Kind exe";
        string ps =
            "$args0 = '" + args.Replace("'", "''") + "';" +
            "$task = Get-ScheduledTask -TaskName '" + UpdateTaskName + "' -ErrorAction SilentlyContinue;" +
            "if ($task -and @($task.Actions)[0].Arguments -eq $args0 -and $task.Principal.UserId -eq 'SYSTEM') { exit 0 }" +
            "$a = New-ScheduledTaskAction -Execute '" + PowerShellExe + "' -Argument $args0;" +
            "$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1);" +
            "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;" +
            "$s = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 45) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable;" +
            "Register-ScheduledTask -TaskName '" + UpdateTaskName + "' -Action $a -Trigger $t -Principal $p -Settings $s -Force | Out-Null";
        if (PowerShell(ps) != 0) { Warn("Guncelleme gorevi olusturulamadi; panelden guncelleme kullanilamayacak."); return; }
        string dir = Path.Combine(DataDir, "update");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "agent.json"), "{\"kind\":\"windows-exe\",\"installedAt\":\"" + DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") + "\"}", new UTF8Encoding(false));
    }

    // An install.ps1 setup ran from C:\dasiiproxy under PM2; drop that PM2
    // entry so it does not start a second copy at boot. The old code dir is
    // left in place for the user to delete (it may hold their own files).
    static void RetireOldInstall(bool oldTrusted)
    {
        if (!oldTrusted || !File.Exists(Path.Combine(OldCodeDir, "server.js"))) return;
        try { Capture(Path.Combine(Sys, "cmd.exe"), "/c pm2 delete dasiiproxy && pm2 save"); } catch { }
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

    // Returns false when the user cancelled.
    static bool Install()
    {
        // install.ps1 (git + PM2) now also installs into Program Files; the
        // exe must not unpack over that checkout and start a second copy.
        if (Directory.Exists(Path.Combine(CodeDir, ".git")))
            throw new InstallError(CodeDir + " install.ps1 (git + PM2) ile kurulmus. Guncellemek icin install.ps1 kullanin; exe'ye gecmek icin once 'pm2 delete dasiiproxy' calistirip bu klasoru silin (veriler " + DataDir + " altinda kalir).");
        string me = WindowsIdentity.GetCurrent().User.Value;
        // Checked before anything is stopped or unpacked.
        RequireSafeExisting(DataDir, me);
        RequireSafeExisting(BackupDir, me);
        bool oldTrusted = AdminOnly(OldCodeDir, me);
        if (Directory.Exists(OldCodeDir) && !oldTrusted)
            Warn("Uyari: " + OldCodeDir + " yalnizca yoneticilerin yazabildigi bir klasor degil; icindeki dosyalar tasinmayacak.");
        bool update = File.Exists(Path.Combine(CodeDir, "server.js")) || (oldTrusted && File.Exists(Path.Combine(OldCodeDir, "server.js")));
        Console.WriteLine("  kip:         " + (update ? "guncelleme" : "yeni kurulum"));
        Console.WriteLine("  kod dizini:  " + CodeDir);
        Console.WriteLine("  veri dizini: " + DataDir + " (korunur, silinmez)");
        if (!Confirm("\nDevam edilsin mi?")) { Console.WriteLine("Iptal edildi."); return false; }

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
        PrepareData(oldTrusted);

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
        RetireOldInstall(oldTrusted);
        InstallUpdateAgent();

        int port = DashboardPort();
        Step("Servis baslatiliyor");
        if (!WaitHealthy(port))
            throw new InstallError("Servis baslamadi. Ayrinti: " + Path.Combine(DataDir, "logs", "service.log"));

        Ok("\n--- Kurulum tamamlandi ---");
        string url = "http://127.0.0.1:" + port;
        Console.WriteLine("Panel: " + url + " (yalnizca bu bilgisayardan).");
        Console.WriteLine("Guvenlik: 80/443 portlarini yalnizca Cloudflare IP araliklarina acin (docs/security.md).");
        Console.WriteLine("Kaldirmak icin: dasiiproxy-setup.exe /uninstall");
        // Not when run unattended (/yes: the update agent, as SYSTEM).
        if (!AssumeYes) { try { Process.Start(url); } catch { } }
        return true;
    }

    static bool Uninstall()
    {
        Console.WriteLine("Kod (" + CodeDir + ") ve servis kaldirilacak. Veriler (" + DataDir + ") korunur.");
        if (!Confirm("Devam edilsin mi?")) { Console.WriteLine("Iptal edildi."); return false; }
        Step("Servis durduruluyor");
        StopService();
        PowerShell("Unregister-ScheduledTask -TaskName '" + TaskName + "' -Confirm:$false -ErrorAction SilentlyContinue");
        PowerShell("Unregister-ScheduledTask -TaskName '" + UpdateTaskName + "' -Confirm:$false -ErrorAction SilentlyContinue");
        Step("Dosyalar siliniyor");
        if (Directory.Exists(CodeDir)) Directory.Delete(CodeDir, true);
        Ok("Kaldirildi. Verileri de silmek isterseniz: " + DataDir);
        return true;
    }

    static int Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        Console.Title = "dasiiproxy kurulum";
        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("--- dasiiproxy kurulumu ---");
        Console.ResetColor();
        var rest = new List<string>();
        foreach (var a in args)
        {
            if (a == "/yes" || a == "/evet") AssumeYes = true;
            else rest.Add(a);
        }
        if (Environment.GetEnvironmentVariable("DASIIPROXY_YES") == "1") AssumeYes = true;
        try
        {
            if (rest.Count >= 2 && rest[0] == "/extract") { Extract(rest[1]); return 0; }
            bool done = rest.Count >= 1 && (rest[0] == "/uninstall" || rest[0] == "/kaldir") ? Uninstall() : Install();
            Pause();
            return done ? 0 : 2;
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
