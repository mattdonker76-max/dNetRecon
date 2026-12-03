using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace NetRecon.App.Controls;

/// <summary>
/// The Donker Cyber Works eye, drawn as vectors. The pupil follows the mouse
/// anywhere on screen and the eye blinks every few seconds and on every mouse
/// click. With <see cref="ShowEmblem"/> it draws the full emblem (ring and
/// shield) around the eye, as in the About window.
/// </summary>
/// <remarks>
/// Geometry comes from dScribe's tools/make-brand-art.ps1, in the same
/// 1330-unit design space, so the two apps' marks match exactly.
///
/// Tracking polls the cursor position about 30 times a second. Nothing is
/// hooked or recorded: it reads where the pointer is and whether a button is
/// down, the same information Windows gives any application. When Windows
/// animations are turned off (Settings, Accessibility, Visual effects) the eye
/// stays still and does not blink.
/// </remarks>
public sealed class DcwEye : FrameworkElement
{
    // Design-space constants.
    private const double CenterX = 665, CenterY = 648;
    private const double TravelX = 26, TravelY = 13, ReachDip = 260;
    private const double ClosedScale = 0.08;
    private static readonly TimeSpan BlinkLength = TimeSpan.FromMilliseconds(140);

    private const string LidPath = "M575 648 C605 597 725 597 755 648 C725 699 605 699 575 648 Z";
    private const string ArcPath = "M 859.9 527.5 A 225 225 0 1 1 711.8 419.9";
    private const string ShieldPath =
        "M665 496 C618 522 576 531 545 529 C540 606 553 686 593 744 C619 782 645 805 665 813 " +
        "C685 805 711 782 737 744 C777 686 790 606 785 529 C754 531 712 522 665 496 Z";

    public static readonly DependencyProperty ShowEmblemProperty = DependencyProperty.Register(
        nameof(ShowEmblem), typeof(bool), typeof(DcwEye),
        new FrameworkPropertyMetadata(false, FrameworkPropertyMetadataOptions.AffectsMeasure, (d, _) => ((DcwEye)d).Rebuild()));

    public bool ShowEmblem
    {
        get => (bool)GetValue(ShowEmblemProperty);
        set => SetValue(ShowEmblemProperty, value);
    }

    private readonly Viewbox _viewbox = new() { Stretch = Stretch.Uniform };
    private readonly TranslateTransform _iris = new();
    private readonly ScaleTransform _lid = new(1, 1, CenterX, CenterY);
    private readonly DispatcherTimer _timer = new(DispatcherPriority.Render) { Interval = TimeSpan.FromMilliseconds(33) };
    private readonly Random _random = new();
    private Canvas? _design;
    private DateTime _nextBlink;
    private DateTime _openAt = DateTime.MinValue;
    private bool _buttonWasDown;

    public DcwEye()
    {
        AddVisualChild(_viewbox);
        AddLogicalChild(_viewbox);
        Rebuild();

        _timer.Tick += (_, _) => Tick();
        Loaded += (_, _) => Start();
        Unloaded += (_, _) => _timer.Stop();
        SystemParameters.StaticPropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(SystemParameters.ClientAreaAnimation))
                Dispatcher.Invoke(Start);
        };
    }

    private static bool MotionAllowed => SystemParameters.ClientAreaAnimation;

    private void Start()
    {
        if (!IsLoaded)
            return;
        if (MotionAllowed)
        {
            ScheduleBlink();
            _timer.Start();
        }
        else
        {
            _timer.Stop();
            _iris.X = _iris.Y = 0;
            _lid.ScaleY = 1;
        }
    }

    private void ScheduleBlink() => _nextBlink = DateTime.UtcNow + TimeSpan.FromMilliseconds(4200 + _random.Next(2500));

    private void Blink()
    {
        _lid.ScaleY = ClosedScale;
        _openAt = DateTime.UtcNow + BlinkLength;
    }

    private void Tick()
    {
        var now = DateTime.UtcNow;
        var window = Window.GetWindow(this);
        if (window is null || window.WindowState == WindowState.Minimized || !IsVisible || _design is null)
            return;

        // Blink: on a timer, and on any mouse click anywhere.
        var down = (GetAsyncKeyState(VkLButton) & 0x8000) != 0 || (GetAsyncKeyState(VkRButton) & 0x8000) != 0;
        if (down && !_buttonWasDown)
            Blink();
        _buttonWasDown = down;

        if (now >= _nextBlink)
        {
            Blink();
            ScheduleBlink();
        }
        if (_lid.ScaleY < 1 && now >= _openAt)
            _lid.ScaleY = 1;

        // Pupil: point at the cursor, travelling further the further away it is.
        if (!GetCursorPos(out var cursor) || PresentationSource.FromVisual(this) is not { CompositionTarget: { } target })
            return;

        Point center;
        try
        {
            center = _design.PointToScreen(new Point(CenterX, CenterY));
        }
        catch (InvalidOperationException)
        {
            return; // not connected to a window this tick
        }

        var toDip = target.TransformFromDevice;
        var delta = toDip.Transform(new Point(cursor.X, cursor.Y)) - toDip.Transform(center);
        var dist = delta.Length;
        double tx = 0, ty = 0;
        if (dist >= 1)
        {
            var reach = Math.Min(1, dist / ReachDip);
            tx = delta.X / dist * TravelX * reach;
            ty = delta.Y / dist * TravelY * reach;
        }

        // Ease towards the target so the movement looks alive rather than jumpy.
        _iris.X += (tx - _iris.X) * 0.35;
        _iris.Y += (ty - _iris.Y) * 0.35;
    }

    private void Rebuild()
    {
        var (minX, minY, size) = ShowEmblem ? (365.0, 340.0, new Size(600, 600)) : (560.0, 596.0, new Size(210, 104));
        var design = new Canvas
        {
            RenderTransform = new TranslateTransform(-minX, -minY),
        };

        if (ShowEmblem)
        {
            design.Children.Add(Stroke(ArcPath, Brushes.Black, 132));
            design.Children.Add(Stroke(ArcPath, Brushes.White, 88));
            design.Children.Add(new Path
            {
                Data = Geometry.Parse(ShieldPath),
                Fill = Brushes.Black,
                Stroke = Brushes.White,
                StrokeThickness = 17,
                StrokeLineJoin = PenLineJoin.Round,
            });
        }

        var iris = new Canvas { RenderTransform = _iris };
        iris.Children.Add(new Path { Data = new EllipseGeometry(new Point(CenterX, CenterY), 36, 36), Fill = Brushes.White });
        iris.Children.Add(new Path { Data = new EllipseGeometry(new Point(CenterX, CenterY), 13, 13), Fill = Brushes.Black });

        var clipped = new Canvas { Clip = Geometry.Parse(LidPath) };
        clipped.Children.Add(iris);

        var eye = new Canvas { RenderTransform = _lid };
        eye.Children.Add(clipped);
        eye.Children.Add(new Path
        {
            Data = Geometry.Parse(LidPath),
            Stroke = Brushes.White,
            StrokeThickness = 14,
            StrokeLineJoin = PenLineJoin.Round,
        });
        design.Children.Add(eye);

        _design = design;
        _viewbox.Child = new Canvas { Width = size.Width, Height = size.Height, ClipToBounds = true, Children = { design } };
    }

    private static Path Stroke(string data, Brush brush, double thickness) => new()
    {
        Data = Geometry.Parse(data),
        Stroke = brush,
        StrokeThickness = thickness,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
    };

    protected override int VisualChildrenCount => 1;

    protected override Visual GetVisualChild(int index) => _viewbox;

    protected override System.Collections.IEnumerator LogicalChildren => new[] { _viewbox }.GetEnumerator();

    protected override Size MeasureOverride(Size availableSize)
    {
        _viewbox.Measure(availableSize);
        return _viewbox.DesiredSize;
    }

    protected override Size ArrangeOverride(Size finalSize)
    {
        _viewbox.Arrange(new Rect(finalSize));
        return finalSize;
    }

    private const int VkLButton = 0x01, VkRButton = 0x02;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativePoint
    {
        public int X;
        public int Y;
    }

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorPos(out NativePoint point);

    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int key);
}
