using System.Windows;

namespace TitanEndpoint.App.Views;

/// <summary>Shows a rule import's result (what loaded, what does not match and why) and the
/// "what TITAN watches" list. Pure display: the text is prepared by RulePacksViewModel.</summary>
public partial class RuleImportReportWindow : Window
{
    public RuleImportReportWindow(string title, string report, string watched)
    {
        InitializeComponent();
        Title = title;
        ReportText.Text = report;
        WatchedText.Text = watched;
        if (string.IsNullOrEmpty(report))
        {
            ReportTab.Visibility = Visibility.Collapsed;
            Tabs.SelectedItem = WatchedTab;
        }
    }

    private void OnClose(object sender, RoutedEventArgs e) => Close();
}
