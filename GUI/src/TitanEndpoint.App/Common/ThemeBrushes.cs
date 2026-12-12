using System.Windows;
using System.Windows.Media;
using TitanEndpoint.Core.Evidence;
using TitanEndpoint.Core.Health;

namespace TitanEndpoint.App.Common;

/// <summary>Central lookup so ViewModels can compute a status Brush without XAML converters.</summary>
public static class ThemeBrushes
{
    public static Brush Get(string key) => (Brush)Application.Current.Resources[key];

    public static Brush Healthy => Get("HealthyBrush");
    public static Brush Warning => Get("WarningBrush");
    public static Brush Critical => Get("CriticalBrush");
    public static Brush Disabled => Get("TextDisabledBrush");
    public static Brush Secondary => Get("TextSecondaryBrush");
    public static Brush Accent => Get("AccentBrush");

    public static Brush ForHealth(HealthStatus status) => status switch
    {
        HealthStatus.Healthy => Healthy,
        HealthStatus.Degraded => Warning,
        HealthStatus.Failed => Critical,
        _ => Disabled
    };

    /// <summary>Nav-rail / overview dot: grey stopped, green active, amber degraded, red failed.</summary>
    public static Brush ForEndpointDot(bool isRunning, HealthStatus health) =>
        !isRunning ? Disabled : ForHealth(health == HealthStatus.Unknown ? HealthStatus.Healthy : health);

    /// <summary>Pale row-background tint for the evidence-notability highlight (Santosh, 2026-11-18)
    /// — see TitanEndpoint.Core.Evidence.EvidenceNotability for what each level actually means.
    /// Deliberately a Brush, like every other helper on this class, rather than a new XAML
    /// IValueConverter — keeps the one existing "ViewModel computes its own Brush" convention this
    /// class already establishes (see BoolToStatusBrushConverter's doc comment for the alternative
    /// this project uses instead, when a converter is the better fit).</summary>
    /// <summary>Row/card tint for an alert by the rule family that raised it: violet for known community
    /// rules (Sigma, Wazuh, imported packs), teal for OpenCTI intel, none for TITAN's own custom rules.</summary>
    public static Brush? ForRuleSource(string source) => source switch
    {
        "sigma" or "wazuh" or "titan" => Get("KnownRuleBrush"),
        "opencti" => Get("IntelRuleBrush"),
        _ => null
    };

    /// <summary>Flagged-incident card tint: TITAN's behavioural level, blended with violet when a known
    /// rule also matched one of the incident's records.</summary>
    public static Brush ForIncident(NotabilityLevel level, bool knownRuleMatched) => (level, knownRuleMatched) switch
    {
        (NotabilityLevel.StandsOut, true) => Get("KnownRuleStandsOutBrush"),
        (NotabilityLevel.Notable, true) => Get("KnownRuleNotableBrush"),
        (_, true) => Get("KnownRuleBrush"),
        _ => ForNotability(level)
    };

    public static Brush ForNotability(NotabilityLevel level) => level switch
    {
        NotabilityLevel.Notable => Get("NotabilityNoticeBrush"),
        NotabilityLevel.StandsOut => Get("NotabilityStandsOutBrush"),
        _ => Get("NotabilityRoutineBrush")
    };
}
