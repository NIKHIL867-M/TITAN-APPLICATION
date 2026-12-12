using System.Diagnostics;
using System.Windows.Automation;
using TitanEndpoint.App.UiTests.Fixtures;

namespace TitanEndpoint.App.UiTests;

/// <summary>One-off, manually-invoked demo (same convention as FleetDemo.cs). Reuses FleetDemo.Run()
/// unmodified to start the real 6-endpoint fleet and generate real cross-endpoint activity (so a real
/// correlated incident with a real file hash and a real destination IP actually exists), then attaches
/// to that same already-open GUI process, navigates to Incident Graph, and clicks "Check Online" on
/// the first real incident card -- a live, real MalwareBazaar/VirusTotal check on this machine's own
/// just-generated evidence, visible on screen the whole time.</summary>
public static class IncidentIntelDemo
{
    public static void Run(int fleetSeconds)
    {
        Console.WriteLine("[DEMO] Starting the real fleet to generate a real correlated incident first (this reuses FleetDemo as-is)...");
        FleetDemo.Run(fleetSeconds);

        var process = Process.GetProcessesByName("TitanEndpoint.App").FirstOrDefault();
        if (process is null) { Console.WriteLine("[DEMO] TitanEndpoint.App is not running after FleetDemo -- aborting."); return; }

        Console.WriteLine("[DEMO] Navigating to 'Incident Graph'...");
        var selected = false;
        for (var attempt = 0; attempt < 5 && !selected; attempt++)
        {
            try { selected = UiAutomationHelpers.SelectByLabel(AutomationElement.FromHandle(process.MainWindowHandle), "Incident Graph"); }
            catch (ElementNotAvailableException) { Thread.Sleep(300); }
        }
        if (!selected) { Console.WriteLine("[DEMO] Could not select 'Incident Graph' nav item."); return; }
        Thread.Sleep(1200);

        Console.WriteLine("[DEMO] Waiting for at least one real incident card to appear...");
        AutomationElement? checkOnlineButton = null;
        var gotIncident = UiAutomationHelpers.WaitUntil(() =>
        {
            var root = AutomationElement.FromHandle(process.MainWindowHandle);
            checkOnlineButton = root.FindFirst(TreeScope.Descendants,
                new AndCondition(
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button),
                    new PropertyCondition(AutomationElement.NameProperty,
                        "Check this incident's real hashes and IPs against MalwareBazaar and VirusTotal")));
            return checkOnlineButton is not null;
        }, TimeSpan.FromSeconds(30));

        if (!gotIncident || checkOnlineButton is null)
        {
            Console.WriteLine("[DEMO] No incident card appeared within 30s -- leaving the GUI open on Incident Graph for manual inspection.");
            return;
        }

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }

        Console.WriteLine("[DEMO] Found a real incident card. Clicking 'Check Online'...");
        UiAutomationHelpers.Invoke(checkOnlineButton);

        Console.WriteLine("[DEMO] Waiting for the real MalwareBazaar/VirusTotal result (can take up to ~15s per observable, sequenced to respect rate limits)...");
        // Precise phrases that only ever come from a real OnlineCheckResultText verdict -- the
        // button's own static Content text also contains "MalwareBazaar"/"VirusTotal" as substrings,
        // so a loose match can pick up the button label instead of the actual result (found live).
        string[] realVerdictMarkers =
        {
            "KNOWN MALWARE", "Not found in MalwareBazaar", "Not found in VirusTotal",
            "not configured (no API key set)", "No checkable observable",
            "antivirus engines flag", "vendors flag",
        };
        string lastSnapshot = "";
        var done = UiAutomationHelpers.WaitUntil(() =>
        {
            var root = AutomationElement.FromHandle(process.MainWindowHandle);
            var texts = UiAutomationHelpers.FindAllByControlType(root, ControlType.Text).Select(t => t.Current.Name);
            var candidate = texts.FirstOrDefault(t => realVerdictMarkers.Any(m => t.Contains(m)));
            if (candidate is null) return false;
            lastSnapshot = candidate;
            return true;
        }, TimeSpan.FromSeconds(60));

        Console.WriteLine(done ? "[DEMO] Got a real result:" : "[DEMO] Still in progress after 60s -- last seen state:");
        Console.WriteLine(lastSnapshot);

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }
        Console.WriteLine("[DEMO] Done. The GUI window is intentionally left open -- this demo does not close it.");
    }

    /// <summary>Launches a fresh GUI instance against whatever the Correlator already has (no fleet
    /// restart needed), navigates to Incident Graph, clicks the first real incident's Check Online
    /// button, and waits for a REAL verdict using precise marker phrases (never the button's own
    /// static label, which also happens to contain the words "MalwareBazaar"/"VirusTotal").</summary>
    public static void RunFreshCheck()
    {
        Console.WriteLine("[DEMO] Launching a fresh real GUI instance...");
        var psi = new ProcessStartInfo { FileName = IsolatedTestProfile.FindAppExecutable(), UseShellExecute = false };
        var process = Process.Start(psi) ?? throw new InvalidOperationException("Process.Start returned null.");
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(25);
        while (process.MainWindowHandle == IntPtr.Zero && DateTime.UtcNow < deadline) { Thread.Sleep(200); process.Refresh(); }
        if (process.MainWindowHandle == IntPtr.Zero) throw new TimeoutException("GUI did not present a main window.");
        Thread.Sleep(2500);

        var selected = false;
        for (var attempt = 0; attempt < 5 && !selected; attempt++)
        {
            try { selected = UiAutomationHelpers.SelectByLabel(AutomationElement.FromHandle(process.MainWindowHandle), "Incident Graph"); }
            catch (ElementNotAvailableException) { Thread.Sleep(300); }
        }
        if (!selected) { Console.WriteLine("[DEMO] Could not select 'Incident Graph'."); return; }
        Thread.Sleep(1200);

        var root = AutomationElement.FromHandle(process.MainWindowHandle);
        var checkOnlineButton = root.FindFirst(TreeScope.Descendants,
            new AndCondition(
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button),
                new PropertyCondition(AutomationElement.NameProperty,
                    "Check this incident's real hashes and IPs against MalwareBazaar and VirusTotal")));
        if (checkOnlineButton is null) { Console.WriteLine("[DEMO] No incident card with a Check Online button found."); return; }

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }
        Console.WriteLine("[DEMO] Clicking 'Check Online' on the first real incident...");
        UiAutomationHelpers.Invoke(checkOnlineButton);

        string[] realVerdictMarkers =
        {
            "KNOWN MALWARE", "Not found in MalwareBazaar", "Not found in VirusTotal",
            "not configured (no API key set)", "No checkable observable",
            "antivirus engines flag", "vendors flag",
        };
        string lastSnapshot = "";
        var done = UiAutomationHelpers.WaitUntil(() =>
        {
            var texts = UiAutomationHelpers.FindAllByControlType(AutomationElement.FromHandle(process.MainWindowHandle), ControlType.Text)
                .Select(t => t.Current.Name);
            var candidate = texts.FirstOrDefault(t => realVerdictMarkers.Any(m => t.Contains(m)));
            if (candidate is null) return false;
            lastSnapshot = candidate;
            return true;
        }, TimeSpan.FromSeconds(60));

        Console.WriteLine(done ? "[DEMO] Got a real result:" : "[DEMO] No real verdict text appeared within 60s.");
        if (done) Console.WriteLine(lastSnapshot);

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }
        Console.WriteLine("[DEMO] Done. The GUI window is intentionally left open.");
    }

    /// <summary>Re-reads the current state of every incident card's result text WITHOUT clicking
    /// anything again -- the button's own static label also contains the words "MalwareBazaar" and
    /// "VirusTotal", so a naive substring search over ALL Text elements can match the button label
    /// instead of the real result. This filters for phrases that only ever come from a real backend
    /// verdict (never from the static button label), and prints every distinct one found.</summary>
    public static void VerifyCurrentState()
    {
        var process = Process.GetProcessesByName("TitanEndpoint.App").FirstOrDefault();
        if (process is null) { Console.WriteLine("[VERIFY] No running TitanEndpoint.App process found."); return; }

        var root = AutomationElement.FromHandle(process.MainWindowHandle);
        var texts = UiAutomationHelpers.FindAllByControlType(root, ControlType.Text).Select(t => t.Current.Name).Distinct();
        string[] realVerdictMarkers =
        {
            "KNOWN MALWARE", "Not found in MalwareBazaar", "Not found in VirusTotal",
            "not configured (no API key set)", "No checkable observable",
            "antivirus engines flag", "vendors flag", "No Auth-Key configured", "No API key configured.",
            "Extracting real observables", "Checking "
        };
        var matches = texts.Where(t => realVerdictMarkers.Any(m => t.Contains(m))).ToList();
        if (matches.Count == 0)
        {
            Console.WriteLine("[VERIFY] No real verdict text found anywhere on screen right now.");
            return;
        }
        Console.WriteLine($"[VERIFY] Found {matches.Count} real result text block(s):");
        foreach (var m in matches) Console.WriteLine($"  -> {m}");
    }

    /// <summary>Diagnostic: navigates to Incident Graph fresh, reports how many Check Online buttons
    /// exist right now, clicks the first one with a brand-new element lookup (never reusing a
    /// potentially-stale reference from an earlier automation pass), and polls with periodic
    /// progress printouts instead of a single all-or-nothing wait.</summary>
    public static void DiagnosticClick()
    {
        var process = Process.GetProcessesByName("TitanEndpoint.App").FirstOrDefault();
        if (process is null) { Console.WriteLine("[DIAG] No running TitanEndpoint.App process found."); return; }

        var selected = false;
        for (var attempt = 0; attempt < 5 && !selected; attempt++)
        {
            try { selected = UiAutomationHelpers.SelectByLabel(AutomationElement.FromHandle(process.MainWindowHandle), "Incident Graph"); }
            catch (ElementNotAvailableException) { Thread.Sleep(300); }
        }
        Console.WriteLine($"[DIAG] Selected Incident Graph nav: {selected}");
        Thread.Sleep(1000);

        var root = AutomationElement.FromHandle(process.MainWindowHandle);
        var buttons = root.FindAll(TreeScope.Descendants,
            new AndCondition(
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button),
                new PropertyCondition(AutomationElement.NameProperty,
                    "Check this incident's real hashes and IPs against MalwareBazaar and VirusTotal")));
        Console.WriteLine($"[DIAG] Check Online buttons currently on screen: {buttons.Count}");
        if (buttons.Count == 0) return;

        var button = buttons[0];
        Console.WriteLine("[DIAG] Invoking the first one...");
        try
        {
            UiAutomationHelpers.Invoke(button);
            Console.WriteLine("[DIAG] Invoke() returned normally (no exception).");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[DIAG] Invoke() THREW: {ex.GetType().Name}: {ex.Message}");
            return;
        }

        for (var i = 0; i < 12; i++)
        {
            Thread.Sleep(5000);
            var texts = UiAutomationHelpers.FindAllByControlType(AutomationElement.FromHandle(process.MainWindowHandle), ControlType.Text)
                .Select(t => t.Current.Name).Where(t => t.Length > 0).Distinct().ToList();
            var interesting = texts.Where(t =>
                t.Contains("Extracting") || t.Contains("Checking ") || t.Contains("KNOWN MALWARE") ||
                t.Contains("Not found in") || t.Contains("not configured") || t.Contains("No checkable") ||
                t.Contains("unreachable") || t.Contains("failed") || t.Contains("Unexpected error")).ToList();
            Console.WriteLine($"[DIAG] t+{(i + 1) * 5}s: {(interesting.Count == 0 ? "(nothing matching yet)" : string.Join(" | ", interesting))}");
            if (interesting.Any(t => !t.Contains("Extracting") && !t.Contains("Checking "))) break;
        }
    }

    /// <summary>Minimal, lower-friction path: on an ALREADY-OPEN GUI window, starts just Process +
    /// Network (2 endpoints instead of FleetDemo's 6 -- fewer UAC prompts, faster), generates a short
    /// burst of real curl.exe activity, waits for the Correlator to join them into a real incident,
    /// then runs the same diagnostic click.</summary>
    public static void MinimalLiveCheck(int activitySeconds)
    {
        var process = Process.GetProcessesByName("TitanEndpoint.App").FirstOrDefault();
        if (process is null) { Console.WriteLine("[MIN] No running TitanEndpoint.App process found."); return; }

        foreach (var navLabel in new[] { "Process", "Network" })
        {
            var selected = false;
            for (var attempt = 0; attempt < 3 && !selected; attempt++)
            {
                try { selected = UiAutomationHelpers.SelectByLabel(AutomationElement.FromHandle(process.MainWindowHandle), navLabel); }
                catch (ElementNotAvailableException) { Thread.Sleep(300); }
            }
            Thread.Sleep(500);
            var btn = UiAutomationHelpers.FindByAutomationId(AutomationElement.FromHandle(process.MainWindowHandle), "StartStopEndpointButton");
            if (btn is not null && btn.Current.Name.Contains("START ENDPOINT"))
            {
                Console.WriteLine($"[MIN] Starting {navLabel}...");
                UiAutomationHelpers.Invoke(btn);
                Thread.Sleep(2000);
            }
            else
            {
                Console.WriteLine($"[MIN] {navLabel} already running or button not found.");
            }
        }

        Console.WriteLine("[MIN] Waiting 10s for endpoints to come fully up...");
        Thread.Sleep(10000);

        Console.WriteLine($"[MIN] Generating real curl.exe traffic for {activitySeconds}s...");
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(activitySeconds);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                using var curl = Process.Start(new ProcessStartInfo
                {
                    FileName = "curl.exe", Arguments = "-s -m 5 https://example.com/",
                    UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardOutput = true, RedirectStandardError = true
                });
                curl?.WaitForExit(6000);
            }
            catch { /* best effort */ }
            Thread.Sleep(2000);
        }

        Console.WriteLine("[MIN] Activity done. Running diagnostic click on Incident Graph...");
        DiagnosticClick();
    }
}
