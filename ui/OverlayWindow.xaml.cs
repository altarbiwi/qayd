using System.Windows;

namespace QaydUI;

public partial class OverlayWindow : Window
{
    public OverlayWindow(string reason, string detail, string quote = "")
    {
        InitializeComponent();
        ReasonText.Text = reason;
        DetailText.Text = string.IsNullOrWhiteSpace(detail) ? "سياسة الحماية المفعّلة" : detail;
        if (!string.IsNullOrWhiteSpace(quote))
            QuoteText.Text = quote;
    }

    private void CloseBtn_Click(object sender, RoutedEventArgs e) => Close();
}
