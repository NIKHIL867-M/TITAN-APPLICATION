using System.Windows.Automation;
using TitanEndpoint.App.UiTests.Fixtures;

namespace TitanEndpoint.App.UiTests;

/// <summary>Live, real-process check for the "Ask TITAN" page (Log Search Assistant): launches the
/// real Release exe, navigates to the page, types a real question, clicks Ask, and waits for a real
/// answer to come back from the actual CUSTOM RULE backend + Groq -- not a mock. Confirms the whole
/// chain (nav wiring, HTTP call to /api/log-search, evidence gathering, Groq call) works end to end
/// against the real app, the same way CustomRuleLiveTests/ProcessLiveTests etc. already do for their
/// own pages.</summary>
public static class LogSearchLiveTests
{
    public static List<string> Run()
    {
        var failures = new List<string>();
        using var profile = new IsolatedTestProfile();
        var process = profile.LaunchAndWaitForMainWindow();
        try
        {
            var root = IsolatedTestProfile.GetRootElement(process);
            var selected = UiAutomationHelpers.SelectByLabel(root, "Ask TITAN");
            Report(failures, selected, "'Ask TITAN' nav item is selectable");
            if (!selected) return failures;

            Thread.Sleep(900);
            root = IsolatedTestProfile.GetRootElement(process);

            var questionBox = UiAutomationHelpers.FindByAutomationId(root, "LogSearchQuestionTextBox");
            Report(failures, questionBox is not null, "Question textbox is present");
            var askButton = UiAutomationHelpers.FindByAutomationId(root, "LogSearchAskButton");
            Report(failures, askButton is not null, "Ask button is present");
            if (questionBox is null || askButton is null) return failures;

            if (questionBox.TryGetCurrentPattern(ValuePattern.Pattern, out var pattern) && pattern is ValuePattern valuePattern)
            {
                valuePattern.SetValue("did python.exe or powershell run recently on this machine");
            }
            else
            {
                Report(failures, false, "Question textbox supports ValuePattern (cannot type into it)");
                return failures;
            }

            UiAutomationHelpers.Invoke(askButton);

            var answered = UiAutomationHelpers.WaitUntil(() =>
            {
                var answerEl = UiAutomationHelpers.FindByAutomationId(IsolatedTestProfile.GetRootElement(process), "LogSearchAnswerText");
                var text = answerEl?.Current.Name ?? "";
                return !text.StartsWith("Ask a question below");
            }, TimeSpan.FromSeconds(40));
            Report(failures, answered, "Answer text changed from the placeholder within 40s (real backend + Groq round trip)");

            var finalRoot = IsolatedTestProfile.GetRootElement(process);
            var finalAnswer = UiAutomationHelpers.FindByAutomationId(finalRoot, "LogSearchAnswerText")?.Current.Name ?? "(none)";
            var finalStatus = UiAutomationHelpers.FindByAutomationId(finalRoot, "LogSearchStatusText")?.Current.Name ?? "(none)";
            Console.WriteLine($"[INFO] Final status: {finalStatus}");
            Console.WriteLine($"[INFO] Final answer: {finalAnswer}");

            Report(failures, !finalAnswer.StartsWith("Could not get an answer") && !finalAnswer.StartsWith("Unexpected error"),
                "Answer is not an error message");
        }
        finally
        {
            IsolatedTestProfile.CloseAndWait(process);
        }
        return failures;
    }

    private static void Report(List<string> failures, bool condition, string name)
    {
        Console.WriteLine($"[{(condition ? "PASS" : "FAIL")}] {name}");
        if (!condition) failures.Add(name);
    }
}
