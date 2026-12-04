using Avalonia;
using Avalonia.Controls;

namespace Charon.Desktop.Views;

/// <summary>A small "?" button with an explanation, instead of text on the page.</summary>
public sealed partial class Help : UserControl
{
    public static readonly StyledProperty<string> TextProperty =
        AvaloniaProperty.Register<Help, string>(nameof(Text), "");

    public Help() => InitializeComponent();

    public string Text
    {
        get => GetValue(TextProperty);
        set => SetValue(TextProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == TextProperty)
            Body.Text = Text;
    }
}
