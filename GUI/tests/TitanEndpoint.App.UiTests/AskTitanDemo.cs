using System.Diagnostics;
using System.Windows.Automation;
using TitanEndpoint.App.UiTests.Fixtures;

namespace TitanEndpoint.App.UiTests;

/// <summary>One-off, manually-invoked demo (same convention as FleetDemo.cs): launches the real GUI
/// against real production settings (not an isolated test profile), navigates to "Ask TITAN", types
/// a real question, clicks Ask, and leaves the window open and in the foreground afterward so the
/// operator can see the real answer on screen and keep using it themselves. Does not touch the
/// native endpoint fleet -- assumes the Custom Rule API is already reachable (started separately).</summary>
public static class AskTitanDemo
{
    public static void Run(string question)
    {
        Console.WriteLine("[DEMO] Launching the real GUI (production settings)...");
        var psi = new ProcessStartInfo { FileName = IsolatedTestProfile.FindAppExecutable(), UseShellExecute = false };
        var process = Process.Start(psi) ?? throw new InvalidOperationException("Process.Start returned null.");
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(25);
        while (process.MainWindowHandle == IntPtr.Zero && DateTime.UtcNow < deadline) { Thread.Sleep(200); process.Refresh(); }
        if (process.MainWindowHandle == IntPtr.Zero) throw new TimeoutException("GUI did not present a main window.");
        Thread.Sleep(2500);

        Console.WriteLine("[DEMO] Navigating to 'Ask TITAN'...");
        var root = AutomationElement.FromHandle(process.MainWindowHandle);
        var selected = false;
        for (var attempt = 0; attempt < 3 && !selected; attempt++)
        {
            try { selected = UiAutomationHelpers.SelectByLabel(root, "Ask TITAN"); }
            catch (ElementNotAvailableException) { Thread.Sleep(300); }
        }
        if (!selected) { Console.WriteLine("[DEMO] Could not select 'Ask TITAN' nav item. Leaving GUI open for manual inspection."); return; }
        Thread.Sleep(900);

        root = AutomationElement.FromHandle(process.MainWindowHandle);
        var questionBox = UiAutomationHelpers.FindByAutomationId(root, "LogSearchQuestionTextBox");
        var askButton = UiAutomationHelpers.FindByAutomationId(root, "LogSearchAskButton");
        if (questionBox is null || askButton is null)
        {
            Console.WriteLine("[DEMO] Could not find the question box or Ask button. Leaving GUI open for manual inspection.");
            return;
        }

        Console.WriteLine($"[DEMO] Typing question: \"{question}\"");
        if (questionBox.TryGetCurrentPattern(ValuePattern.Pattern, out var patternObj) && patternObj is ValuePattern valuePattern)
            valuePattern.SetValue(question);

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }

        Console.WriteLine("[DEMO] Clicking Ask...");
        UiAutomationHelpers.Invoke(askButton);

        var answered = UiAutomationHelpers.WaitUntil(() =>
        {
            var answerEl = UiAutomationHelpers.FindByAutomationId(AutomationElement.FromHandle(process.MainWindowHandle), "LogSearchAnswerText");
            var text = answerEl?.Current.Name ?? "";
            return !text.StartsWith("Ask a question below");
        }, TimeSpan.FromSeconds(45));

        var finalRoot = AutomationElement.FromHandle(process.MainWindowHandle);
        var finalAnswer = UiAutomationHelpers.FindByAutomationId(finalRoot, "LogSearchAnswerText")?.Current.Name ?? "(none)";
        var finalStatus = UiAutomationHelpers.FindByAutomationId(finalRoot, "LogSearchStatusText")?.Current.Name ?? "(none)";

        Console.WriteLine(answered ? "[DEMO] Got a real answer back:" : "[DEMO] No answer appeared within 45s. Current state:");
        Console.WriteLine($"[DEMO] Status: {finalStatus}");
        Console.WriteLine($"[DEMO] Answer: {finalAnswer}");

        try { NativeMethods.SetForegroundWindow(process.MainWindowHandle); } catch { /* best effort */ }
        Console.WriteLine("[DEMO] Done. The GUI window is intentionally left open -- this demo does not close it.");
    }
}
