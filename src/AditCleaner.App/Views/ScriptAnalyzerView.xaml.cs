using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using AditCleaner.App.ViewModels;

namespace AditCleaner.App.Views;

public partial class ScriptAnalyzerView : UserControl
{
    private ScriptAnalyzerViewModel? _vm;

    public ScriptAnalyzerView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (_vm is not null) _vm.PropertyChanged -= OnVmPropertyChanged;
        _vm = DataContext as ScriptAnalyzerViewModel;
        if (_vm is not null) _vm.PropertyChanged += OnVmPropertyChanged;
    }

    /// <summary>When a finding is selected, scroll the code viewer to its line (pure view concern).</summary>
    private void OnVmPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(ScriptAnalyzerViewModel.SelectedFinding) || _vm?.SelectedFinding?.Line is not int line) return;
        if (line < 1 || line > _vm.Lines.Count) return;
        var item = _vm.Lines[line - 1];
        CodeList.SelectedItem = item;
        CodeList.ScrollIntoView(item);
    }
}
