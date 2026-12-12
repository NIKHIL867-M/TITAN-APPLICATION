using System.Windows.Media;
using TitanEndpoint.App.Common;
using TitanEndpoint.Core.Evidence;

namespace TitanEndpoint.App.ViewModels;

public sealed class ActivityItemViewModel
{
    public required DateTimeOffset TimeUtc { get; init; }
    public required string EndpointIcon { get; init; }
    public required string EndpointName { get; init; }
    public required string EventType { get; init; }
    public required string MainEntity { get; init; }
    public string TimeLocalText => TimeUtc.ToLocalTime().ToString("HH:mm:ss");

    /// <summary>Preserves a link back to the original source record (FORU.TXT 7.3: "preserve
    /// links to the original source record") — the raw JSON line this timeline entry summarizes.</summary>
    public string RawJson { get; init; } = "";

    /// <summary>Santosh, 2026-11-18: visual-triage highlight only — see EvidenceNotability's own
    /// doc comment for exactly what each level means and why this is deliberately not a threat
    /// score. Defaults to Routine (no highlight) so a caller that never sets it behaves exactly as
    /// before this feature existed.</summary>
    public NotabilityResult Notability { get; init; } = NotabilityResult.Routine;

    public Brush NotabilityBrush => ThemeBrushes.ForNotability(Notability.Level);

    /// <summary>Bound as the row's ToolTip. Null (not merely empty) for a Routine row — WPF only
    /// suppresses a ToolTip when the bound value itself is null, an empty string would still show
    /// an empty popup.</summary>
    public string? NotabilityReason => string.IsNullOrEmpty(Notability.Reason) ? null : Notability.Reason;

    public RelayCommand OpenEvidenceCommand => new(() =>
        System.Windows.MessageBox.Show(System.Windows.Application.Current?.MainWindow, RawJson, $"{EndpointName} — Original Evidence Record",
            System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Information));
}
