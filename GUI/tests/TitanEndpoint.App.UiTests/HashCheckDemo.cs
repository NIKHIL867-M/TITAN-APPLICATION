using System.Diagnostics;
using System.Windows.Automation;
using TitanEndpoint.App.UiTests.Fixtures;

namespace TitanEndpoint.App.UiTests;

/// <summary>One-off, manually-invoked demo (same convention as FleetDemo.cs / AskTitanDemo.cs):
/// launches the real GUI against real production settings, navigates to Files, drives the native
/// "Choose File..." open-file dialog to pick a real file, hashes it locally, clicks "Check Online",
/// and leaves the window open and in the foreground so the operator can see the real MalwareBazaar/
/// VirusTotal verdict on screen. Assumes the Custom Rule API is already reachable (started
/// separately).</summary>
public static class HashCheckDemo
{
    /// <summary>Attaches to an already-running TitanEndpoint.App process (e.g. one left mid-flow
    /// by Run() after the file path was already submitted some other way) and finishes the
    /// remaining steps: wait for local hashing to complete, click Check Online, report the result.</summary>
    public static void RunAttached()
    {
        var existing = Process.GetProcessesByName("TitanEndpoint.App").FirstOrDefault();
        if (existing is null) { Console.WriteLine("[DEMO] No running TitanEndpoint.App process found."); return; }
        var process = existing;

        Console.WriteLine("[DEMO] Attached to the running TITAN Endpoint window.");
        Console.WriteLine("[DEMO] Waiting for local hashing to finish...");
        var hashed = UiAutomationHelpers.WaitUntil(() =>
        {
            var statusEl = UiAutomationHelpers.FindByAutomationId(AutomationElement.FromHandle(process.MainWindowHandle), "HashStatusText");
            var text = statusEl?.Current.Name ?? "";
            return text.StartsWith("Done in");
        }, TimeSpan.FromSeconds(20));
        if (!hashed) { Console.WriteLine("[DEMO] Hashing did not complete within 20s."); return; }

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }

        var root = AutomationElement.FromHandle(process.MainWindowHandle);
        var checkOnlineButton = UiAutomationHelpers.FindByAutomationId(root, "CheckHashOnlineButton");
        if (checkOnlineButton is null) { Console.WriteLine("[DEMO] Could not find 'Check Online' button."); return; }

        Console.WriteLine("[DEMO] Clicking 'Check Online'...");
        UiAutomationHelpers.Invoke(checkOnlineButton);

        var answered = UiAutomationHelpers.WaitUntil(() =>
        {
            var resultEl = UiAutomationHelpers.FindByAutomationId(AutomationElement.FromHandle(process.MainWindowHandle), "HashOnlineCheckResultText");
            var text = resultEl?.Current.Name ?? "";
            return text.Length > 0 && !text.StartsWith("Checking MalwareBazaar");
        }, TimeSpan.FromSeconds(30));

        var finalRoot = AutomationElement.FromHandle(process.MainWindowHandle);
        var finalResult = UiAutomationHelpers.FindByAutomationId(finalRoot, "HashOnlineCheckResultText") is { } el ? el.Current.Name : "(none)";
        var finalHashValue = UiAutomationHelpers.FindAllByControlType(finalRoot, ControlType.Text)
            .Select(t => t.Current.Name).FirstOrDefault(n => n.Length == 64 && n.All(Uri.IsHexDigit)) ?? "(hash not found on screen)";

        Console.WriteLine(answered ? "[DEMO] Got a real online-check result:" : "[DEMO] No result appeared within 30s. Current state:");
        Console.WriteLine($"[DEMO] SHA-256: {finalHashValue}");
        Console.WriteLine($"[DEMO] Online check result:\n{finalResult}");

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }
        Console.WriteLine("[DEMO] Done. The GUI window is intentionally left open -- this demo does not close it.");
    }

    public static void Run(string filePath)
    {
        Console.WriteLine("[DEMO] Launching the real GUI (production settings)...");
        var psi = new ProcessStartInfo { FileName = IsolatedTestProfile.FindAppExecutable(), UseShellExecute = false };
        var process = Process.Start(psi) ?? throw new InvalidOperationException("Process.Start returned null.");
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(25);
        while (process.MainWindowHandle == IntPtr.Zero && DateTime.UtcNow < deadline) { Thread.Sleep(200); process.Refresh(); }
        if (process.MainWindowHandle == IntPtr.Zero) throw new TimeoutException("GUI did not present a main window.");
        Thread.Sleep(2500);

        Console.WriteLine("[DEMO] Navigating to 'Files'...");
        var root = AutomationElement.FromHandle(process.MainWindowHandle);
        var selected = false;
        for (var attempt = 0; attempt < 3 && !selected; attempt++)
        {
            try { selected = UiAutomationHelpers.SelectByLabel(root, "Files"); }
            catch (ElementNotAvailableException) { Thread.Sleep(300); }
        }
        if (!selected) { Console.WriteLine("[DEMO] Could not select 'Files' nav item."); return; }
        Thread.Sleep(700);

        root = AutomationElement.FromHandle(process.MainWindowHandle);
        var chooseButton = UiAutomationHelpers.FindByAutomationId(root, "ChooseFileToHashButton");
        if (chooseButton is null) { Console.WriteLine("[DEMO] Could not find 'Choose File...' button."); return; }

        Console.WriteLine("[DEMO] Clicking 'Choose File...'...");
        UiAutomationHelpers.Invoke(chooseButton);

        Console.WriteLine($"[DEMO] Waiting for the Open File dialog, then typing: {filePath}");
        AutomationElement? dialog = null;
        var dialogDeadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (dialog is null && DateTime.UtcNow < dialogDeadline)
        {
            dialog = AutomationElement.RootElement.FindFirst(TreeScope.Children,
                new AndCondition(
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Window),
                    new PropertyCondition(AutomationElement.NameProperty, "Choose a file to hash")));
            if (dialog is null) Thread.Sleep(300);
        }
        if (dialog is null) { Console.WriteLine("[DEMO] Open File dialog did not appear within 10s."); return; }

        var editBoxes = dialog.FindAll(TreeScope.Descendants, new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit));
        AutomationElement? nameEdit = null;
        foreach (AutomationElement e in editBoxes)
        {
            if (e.TryGetCurrentPattern(ValuePattern.Pattern, out _)) { nameEdit = e; break; }
        }
        if (nameEdit is null) { Console.WriteLine("[DEMO] Could not find the filename edit box in the Open dialog."); return; }

        if (nameEdit.TryGetCurrentPattern(ValuePattern.Pattern, out var vp) && vp is ValuePattern valuePattern)
            valuePattern.SetValue(filePath);

        var openButton = dialog.FindFirst(TreeScope.Descendants,
            new AndCondition(
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button),
                new PropertyCondition(AutomationElement.NameProperty, "Open")));
        if (openButton is null) { Console.WriteLine("[DEMO] Could not find the Open button."); return; }
        UiAutomationHelpers.Invoke(openButton);

        Console.WriteLine("[DEMO] Waiting for local hashing to finish...");
        root = AutomationElement.FromHandle(process.MainWindowHandle);
        var hashed = UiAutomationHelpers.WaitUntil(() =>
        {
            var statusEl = UiAutomationHelpers.FindByAutomationId(AutomationElement.FromHandle(process.MainWindowHandle), "HashStatusText");
            var text = statusEl?.Current.Name ?? "";
            return text.StartsWith("Done in");
        }, TimeSpan.FromSeconds(20));
        if (!hashed) { Console.WriteLine("[DEMO] Hashing did not complete within 20s."); return; }

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }

        root = AutomationElement.FromHandle(process.MainWindowHandle);
        var checkOnlineButton = UiAutomationHelpers.FindByAutomationId(root, "CheckHashOnlineButton");
        if (checkOnlineButton is null) { Console.WriteLine("[DEMO] Could not find 'Check Online' button."); return; }

        Console.WriteLine("[DEMO] Clicking 'Check Online'...");
        UiAutomationHelpers.Invoke(checkOnlineButton);

        var answered = UiAutomationHelpers.WaitUntil(() =>
        {
            var resultEl = UiAutomationHelpers.FindByAutomationId(AutomationElement.FromHandle(process.MainWindowHandle), "HashOnlineCheckResultText");
            var text = resultEl?.Current.Name ?? "";
            return text.Length > 0 && !text.StartsWith("Checking MalwareBazaar");
        }, TimeSpan.FromSeconds(30));

        var finalRoot = AutomationElement.FromHandle(process.MainWindowHandle);
        var finalHash = UiAutomationHelpers.FindByAutomationId(finalRoot, "HashOnlineCheckResultText") is { } el ? el.Current.Name : "(none)";
        var finalHashValue = UiAutomationHelpers.FindAllByControlType(finalRoot, ControlType.Text)
            .Select(t => t.Current.Name).FirstOrDefault(n => n.Length == 64 && n.All(Uri.IsHexDigit)) ?? "(hash not found on screen)";

        Console.WriteLine(answered ? "[DEMO] Got a real online-check result:" : "[DEMO] No result appeared within 30s. Current state:");
        Console.WriteLine($"[DEMO] File hashed: {filePath}");
        Console.WriteLine($"[DEMO] SHA-256: {finalHashValue}");
        Console.WriteLine($"[DEMO] Online check result:\n{finalHash}");

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }
        Console.WriteLine("[DEMO] Done. The GUI window is intentionally left open -- this demo does not close it.");
    }
}
