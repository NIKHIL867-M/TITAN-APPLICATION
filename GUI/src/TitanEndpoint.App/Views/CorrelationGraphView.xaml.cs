using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Animation;

namespace TitanEndpoint.App.Views;

public partial class CorrelationGraphView : UserControl
{
    public CorrelationGraphView()
    {
        InitializeComponent();
        Loaded += (_, _) =>
        {
            PlayEntranceFade();
            var win = Window.GetWindow(this);
            if (win is not null) { win.SizeChanged -= OnWindowSized; win.SizeChanged += OnWindowSized; }
            UpdateFit();
        };
        Unloaded += (_, _) => { var win = Window.GetWindow(this); if (win is not null) win.SizeChanged -= OnWindowSized; };
    }

    private const double BaseW = 380, BaseH = 300;
    private void OnWindowSized(object sender, SizeChangedEventArgs e) => UpdateFit();

    /// <summary>Scales the whole diagram to the room the card actually has, so a maximized window gets a
    /// big readable graph instead of a small fixed one. The Zoom slider multiplies on top of this.</summary>
    private void GraphScroll_SizeChanged(object sender, SizeChangedEventArgs e) => UpdateFit();

    /// <summary>Width comes from the card; height comes from the WINDOW (minus the fixed header and text
    /// above the graph), never from the card itself -- the card grows with its content, so sizing the
    /// graph from the card's own height would feed back on itself.</summary>
    private void UpdateFit()
    {
        var w = GraphScroll.ActualWidth - 24;
        var win = Window.GetWindow(this);
        var h = win is null ? GraphScroll.MinHeight : win.ActualHeight - 500;   // DIPs used by everything above and below the graph
        var fit = Math.Min(w / BaseW, Math.Max(h, 250) / BaseH);
        if (double.IsNaN(fit) || fit <= 0) return;
        fit = Math.Clamp(fit, 0.8, 2.2);
        FitScale.ScaleX = fit; FitScale.ScaleY = fit;
    }

    private void GraphScroll_PreviewMouseWheel(object sender, System.Windows.Input.MouseWheelEventArgs e)
    {
        if ((System.Windows.Input.Keyboard.Modifiers & System.Windows.Input.ModifierKeys.Control) == 0) return;
        ZoomSlider.Value = Math.Clamp(ZoomSlider.Value + (e.Delta > 0 ? 0.1 : -0.1), ZoomSlider.Minimum, ZoomSlider.Maximum);
        e.Handled = true;
    }

    private void ResetView_Click(object sender, RoutedEventArgs e)
    {
        ZoomSlider.Value = 1.0;
        GraphScroll.ScrollToHome();
        if (DataContext is ViewModels.CorrelationGraphViewModel vm) vm.ShowAllIncidentsCommand.Execute(null);
    }

    private void Node_MouseEnter(object sender, System.Windows.Input.MouseEventArgs e)
    {
        if (DataContext is ViewModels.CorrelationGraphViewModel vm && (sender as FrameworkElement)?.DataContext is ViewModels.FlowNodeViewModel n)
            vm.HoverEndpoint(n.Key);
    }

    private void Node_MouseLeave(object sender, System.Windows.Input.MouseEventArgs e)
    {
        if (DataContext is ViewModels.CorrelationGraphViewModel vm) vm.HoverEndpoint(null);
    }

    /// <summary>Whole pentagon (nodes + whatever edges already exist) fades in once when the page is
    /// first opened. Each edge added later fades in again on its own (FlowEdgeControl) -- the two
    /// compose harmlessly since both start from full-transparent. Duration read fresh from
    /// "MotionDuration" at animation-start time, same Reduced-Motion-safe convention as RadialGauge
    /// and FlowEdgeControl -- see App.xaml.cs's ApplyReducedMotion doc comment for why a
    /// Storyboard-embedded DynamicResource is not used here instead.</summary>
    private void PlayEntranceFade()
    {
        var duration = (Duration)(GraphCanvasRoot.TryFindResource("MotionDuration") ?? new Duration(TimeSpan.FromSeconds(0.14)));
        if (duration.TimeSpan == TimeSpan.Zero) { GraphCanvasRoot.Opacity = 1; return; }
        GraphCanvasRoot.Opacity = 0;
        GraphCanvasRoot.BeginAnimation(UIElement.OpacityProperty,
            new DoubleAnimation(0, 1, duration) { EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseOut } });
    }
}
