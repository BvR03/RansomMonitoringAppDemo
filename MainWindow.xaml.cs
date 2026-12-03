
using CanaryDetection.Services;
using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using System.Text.Json;

namespace CanaryDetection;

public partial class MainWindow : Window
{
    private readonly FileMonitorService _monitor = new();

    private readonly RansomBehaviorScanner _behaviorScanner = new(enableNetworkIsolation: false);
    private readonly List<DetectionRecord> _history = new();

    private static readonly string HistoryFile = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
    "CanaryDetection",
    "detection-history.json");

    private readonly DefenderMonitor _defenderMonitor = new();

    // Network alert listener (Suricata syslog from pfSense)
    private readonly SuricataAlertListener _network = new(514);
    private int _netTotal;
    private int _netHigh;
    private int _netInside;


    private readonly DispatcherTimer _chartTimer = new()
    {
        Interval = TimeSpan.FromSeconds(30)
    };

    private int _detectionCount;
    private int _chartRangeMinutes = 60;

    private static readonly Brush AccentBrush =
        new SolidColorBrush(Color.FromRgb(251, 146, 60));

    private static readonly Brush InfoBrush =
        new SolidColorBrush(Color.FromRgb(253, 186, 116));

    private static readonly Brush MutedBrush =
        new SolidColorBrush(Color.FromRgb(161, 161, 170));

    private sealed class DetectionRecord
    {
        public DateTime Timestamp { get; init; }
        public string Type { get; init; } = "";
        public string Path { get; init; } = "";

        public override string ToString() =>
            $"[{Timestamp:yyyy-MM-dd HH:mm:ss}] {Type,-9} {Path}";
    }

    public MainWindow()
    {
        InitializeComponent();
        LoadHistory();

        EnvironmentPath.Text = _monitor.BaseDirectory;

        _monitor.DetectionOccurred += Monitor_DetectionOccurred;
        _monitor.MonitoringChanged += Monitor_MonitoringChanged;
        _monitor.WatcherError += Monitor_WatcherError;

        _defenderMonitor.RansomwareCheckRequested += Defender_RansomwareCheckRequested;
        _defenderMonitor.DefenderEventReceived += Defender_EventReceived;

        try
        {
            _defenderMonitor.Start();
        }
        catch (Exception ex)
        {
            AddLog("Defender monitor error: " + ex.Message, Brushes.OrangeRed);
        }

        Closed += (_, _) => _defenderMonitor.Stop();

        _chartTimer.Tick += (_, _) => RefreshActivityChart();
        _chartTimer.Start();

        // Load detection history from localappdata log
        LoadHistoryFromLog();

        _behaviorScanner.LogMessage += msg =>
            Dispatcher.BeginInvoke(() => AddLog(msg, InfoBrush));

        _behaviorScanner.CriticalAlert += alert =>
            Dispatcher.BeginInvoke(() =>
            {
                AddLog($"ALERT: {alert}", Brushes.IndianRed);
                MessageBox.Show(
                    alert,
                    "Ransomware Behavior Alert",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            });

        _behaviorScanner.Start();

        try
        {
            _monitor.Start();
            BehaviorScannerPathText.Text =
            $"Watched path: {Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)}";

            _behaviorScanner.LogMessage += msg =>
                Dispatcher.BeginInvoke(() =>
                {
                    AddLog(msg, InfoBrush);
                    AddScannerLog(msg, InfoBrush);
                });
            AddLog(
                "Monitoring started. Add a file or folder to protect it.",
                InfoBrush);
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }

        _network.AlertReceived += Network_AlertReceived;
        _network.ListenerError += Network_ListenerError;
        try
        {
            _network.Start();
            NetListenerStatus.Text = "● LISTENING :514";
            NetListenerStatus.Foreground = AccentBrush;
        }
        catch (Exception ex)
        {
            NetListenerStatus.Text = "● ERROR";
            AddLog("Network listener failed: " + ex.Message, Brushes.OrangeRed);
        }

        RefreshDashboard();
        RefreshHistory();
        RefreshActivityChart();
        NavigateTo("Dashboard");
    }

    // NAVIGATION

    private void DashboardNav_Click(object sender, RoutedEventArgs e)
        => NavigateTo("Dashboard");

    private void FilesNav_Click(object sender, RoutedEventArgs e)
        => NavigateTo("Files");

    private void FoldersNav_Click(object sender, RoutedEventArgs e)
        => NavigateTo("Folders");

    private void HistoryNav_Click(object sender, RoutedEventArgs e)
        => NavigateTo("History");

    private void ScannerNav_Click(object sender, RoutedEventArgs e)
    => NavigateTo("Scanner");

    private void NetworkNav_Click(object sender, RoutedEventArgs e)
        => NavigateTo("Network");

    private void NavigateTo(string page)
    {
        DashboardPage.Visibility = page == "Dashboard"
            ? Visibility.Visible : Visibility.Collapsed;
        FilesPage.Visibility = page == "Files"
            ? Visibility.Visible : Visibility.Collapsed;
        FoldersPage.Visibility = page == "Folders"
            ? Visibility.Visible : Visibility.Collapsed;
        HistoryPage.Visibility = page == "History"
            ? Visibility.Visible : Visibility.Collapsed;
        ScannerPage.Visibility = page == "Scanner"
            ? Visibility.Visible : Visibility.Collapsed;
        NetworkPage.Visibility = page == "Network"
            ? Visibility.Visible : Visibility.Collapsed;

        PageTitle.Text = page switch
        {
            "Files" => "Protected Files",
            "Folders" => "Protected Folders",
            "History" => "Detection History",
            "Scanner" => "File Scanner",
            "Network" => "Network Alerts",
            _ => "Security Dashboard"
        };

        PageSubtitle.Text = page switch
        {
            "Files" => "Manage your monitored files",
            "Folders" => "Manage your monitored directories",
            "History" => "Search and review detected file changes",
            "Scanner" => "Scan your files",
            "Network" => "Live intrusion alerts from Suricata",
            _ => "Real-time file integrity monitoring"
        };

        SetNavStyle(DashboardNav, page == "Dashboard");
        SetNavStyle(FilesNav, page == "Files");
        SetNavStyle(FoldersNav, page == "Folders");
        SetNavStyle(HistoryNav, page == "History");
        SetNavStyle(ScannerNav, page == "Scanner");
        SetNavStyle(NetworkNav, page == "Network");

        if (page == "History")
            RefreshActivityChart();
    }

    private static void SetNavStyle(Button button, bool selected)
    {
        button.Background = selected
            ? new SolidColorBrush(Color.FromRgb(41, 32, 26))
            : Brushes.Transparent;

        button.Foreground = selected
            ? AccentBrush
            : new SolidColorBrush(Color.FromRgb(212, 212, 216));

        button.FontWeight = selected
            ? FontWeights.Bold : FontWeights.Normal;
    }

    // DETECTION EVENTS

    private void Monitor_DetectionOccurred(
        object? sender, DetectionEventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            _detectionCount++;

            string action = e.ChangeType.ToString().ToUpperInvariant();

            string detail = e.OldRelativePath is null
                ? e.RelativePath
                : $"{e.OldRelativePath} → {e.RelativePath}";

            Brush eventColor = e.ChangeType switch
            {
                WatcherChangeTypes.Deleted => Brushes.IndianRed,
                WatcherChangeTypes.Renamed => Brushes.Gold,
                WatcherChangeTypes.Created => InfoBrush,
                _ => AccentBrush
            };

            _history.Insert(0, new DetectionRecord
            {
                Timestamp = e.Timestamp,
                Type = action,
                Path = detail
            });

            if (_history.Count > 2000)
                _history.RemoveAt(_history.Count - 1);

            SaveHistory();

            AddLog(
                $"[{e.Timestamp:HH:mm:ss}] {action,-8} {detail}",
                eventColor);

            RefreshHistory();
            RefreshDashboard();
            RefreshActivityChart();
        });
    }

    private void Monitor_MonitoringChanged(object? sender, EventArgs e)
    {
        Dispatcher.BeginInvoke(RefreshDashboard);
    }

    private void Monitor_WatcherError(object? sender, ErrorEventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            AddLog(
                $"WATCHER ERROR: {e.GetException().Message}",
                Brushes.OrangeRed);

            MessageBox.Show(
                "The file watcher reported an error. Monitoring may have missed changes.",
                "Canary warning",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        });
    }


    private void Defender_RansomwareCheckRequested()
    {
        Dispatcher.BeginInvoke(() =>
        {
            AddLog(
                "DEFENDER: Additional ransomware checks requested.",
                Brushes.Orange);
        });
    }

    //  Defender event details
    private void Defender_EventReceived(string details)
    {
        Dispatcher.BeginInvoke(() =>
        {
            AddLog(details, Brushes.Orange);

            _history.Insert(0, new DetectionRecord
            {
                Timestamp = DateTime.Now,
                Type = "Defender",
                Path = details.Replace("\r", "").Replace("\n", " | ")
            });

            if (_history.Count > 2000)
                _history.RemoveAt(_history.Count - 1);

            SaveHistory();
            RefreshHistory();
            RefreshActivityChart();
        });
    }

    // DASHBOARD

    private void RefreshDashboard()
    {
        FilesCount.Text = _monitor.ProtectedFileCount.ToString();
        FoldersCount.Text = _monitor.ProtectedFolderCount.ToString();

        var files = _monitor.MonitoredFiles.ToArray();
        var folders = _monitor.MonitoredFolders.ToArray();

        FilesList.ItemsSource = files;
        FilesDetailList.ItemsSource = files;
        FoldersList.ItemsSource = folders;
        FoldersDetailList.ItemsSource = folders;

        DetectionsCount.Text = _detectionCount.ToString();

        bool running = _monitor.IsRunning;

        StatusText.Text = running
            ? "● MONITORING ACTIVE"
            : "● MONITORING PAUSED";

        StatusText.Foreground = running ? AccentBrush : MutedBrush;

        ToggleIcon.Data = Geometry.Parse(
            running
                ? "M6,4 H9 V20 H6 Z M15,4 H18 V20 H15 Z"
                : "M7,4 L20,12 L7,20 Z");

        ToggleIcon.Fill = running ? AccentBrush : Brushes.White;

        ToggleButton.ToolTip = running
            ? "Pause monitoring" : "Resume monitoring";

        ToggleButton.Background = new SolidColorBrush(
            running
                ? Color.FromRgb(41, 32, 26)
                : Color.FromRgb(234, 88, 12));
    }

    // FILE MANAGEMENT

    private void AddFile_Click(object sender, RoutedEventArgs e)
    {
        string? path = PromptForRelativePath(
            "Add monitored file",
            "Enter a relative file path or browse for an existing file:",
            browseFolder: false);

        if (path is null)
            return;

        try
        {
            bool added = _monitor.AddFile(path);
            AddLog(
                added ? $"Protected file: {path}" : $"Already protected: {path}",
                InfoBrush);
            RefreshDashboard();
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    private void RemoveFile_Click(object sender, RoutedEventArgs e)
    {
        if (FilesDetailList.SelectedItem is not string name)
        {
            MessageBox.Show("Select a file first.");
            return;
        }

        try
        {
            if (_monitor.RemoveFile(name))
                AddLog($"Stopped protecting file: {name}", InfoBrush);
            RefreshDashboard();
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    private void OpenFileLocation_Click(object sender, RoutedEventArgs e)
    {
        if (FilesDetailList.SelectedItem is string name)
            OpenLocation(name, false);
        else
            MessageBox.Show("Select a file first.");
    }

    private void FilesList_DoubleClick(
        object sender, MouseButtonEventArgs e)
    {
        NavigateTo("Files");
    }

    // FOLDER MANAGEMENT

    private void AddFolder_Click(object sender, RoutedEventArgs e)
    {
        string? path = PromptForRelativePath(
            "Monitor folder",
            "Enter a relative folder path or browse for an existing folder:",
            browseFolder: true);

        if (path is null)
            return;

        try
        {
            bool added = _monitor.MonitorFolder(path);
            AddLog(
                added ? $"Protected folder: {path}" : $"Already protected: {path}",
                InfoBrush);
            RefreshDashboard();
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    private void CreateFolder_Click(object sender, RoutedEventArgs e)
    {
        string? name = PromptForRelativePath(
            "Create demo folder",
            "New folder relative to VirtualDemoEnvironment:");

        if (name is null)
            return;

        try
        {
            if (System.IO.Path.IsPathRooted(name))
                throw new ArgumentException("Use a relative folder path.");

            string fullPath = System.IO.Path.GetFullPath(
                System.IO.Path.Combine(
                    _monitor.BaseDirectory,
                    name.Trim()
                        .Replace('/', System.IO.Path.DirectorySeparatorChar)
                        .Replace('\\', System.IO.Path.DirectorySeparatorChar)));

            string relative = System.IO.Path.GetRelativePath(
                _monitor.BaseDirectory, fullPath);

            if (relative == ".." ||
                relative.StartsWith(
                    ".." + System.IO.Path.DirectorySeparatorChar,
                    StringComparison.Ordinal) ||
                System.IO.Path.IsPathRooted(relative))
            {
                throw new ArgumentException(
                    "Folder must stay inside VirtualDemoEnvironment.");
            }

            Directory.CreateDirectory(fullPath);
            AddLog($"Created folder: {relative}", InfoBrush);
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    private void RemoveFolder_Click(object sender, RoutedEventArgs e)
    {
        if (FoldersDetailList.SelectedItem is not string name)
        {
            MessageBox.Show("Select a folder first.");
            return;
        }

        try
        {
            if (_monitor.RemoveFolder(name))
                AddLog($"Stopped protecting folder: {name}", InfoBrush);
            RefreshDashboard();
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    private void OpenFolderLocation_Click(object sender, RoutedEventArgs e)
    {
        if (FoldersDetailList.SelectedItem is string name)
            OpenLocation(name, true);
        else
            MessageBox.Show("Select a folder first.");
    }

    private void FoldersList_DoubleClick(
        object sender, MouseButtonEventArgs e)
    {
        NavigateTo("Folders");
    }

    private void OpenLocation(string relativePath, bool isFolder)
    {
        try
        {
            string fullPath = System.IO.Path.GetFullPath(
                System.IO.Path.Combine(_monitor.BaseDirectory, relativePath));

            string relative = System.IO.Path.GetRelativePath(
                _monitor.BaseDirectory, fullPath);

            if (relative == ".." ||
                relative.StartsWith(
                    ".." + System.IO.Path.DirectorySeparatorChar,
                    StringComparison.Ordinal) ||
                System.IO.Path.IsPathRooted(relative))
            {
                throw new ArgumentException("Invalid location.");
            }

            if (isFolder)
            {
                if (!Directory.Exists(fullPath))
                    throw new DirectoryNotFoundException(fullPath);

                Process.Start(new ProcessStartInfo
                {
                    FileName = fullPath,
                    UseShellExecute = true
                });
            }
            else
            {
                if (!File.Exists(fullPath))
                    throw new FileNotFoundException(
                        "File no longer exists.", fullPath);

                Process.Start(new ProcessStartInfo
                {
                    FileName = "explorer.exe",
                    Arguments = $"/select,\"{fullPath}\"",
                    UseShellExecute = true
                });
            }
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    // MONITOR CONTROL

    private void ToggleMonitoring_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (_monitor.IsRunning)
            {
                _monitor.Stop();
                AddLog("Monitoring paused.", Brushes.DarkOrange);
            }
            else
            {
                _monitor.Start();
                AddLog("Monitoring resumed.", AccentBrush);
            }

            RefreshDashboard();
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    // HISTORY

    private void HistoryFilter_Changed(object sender, RoutedEventArgs e)
    {
        if (HistorySearch is null ||
            HistoryTypeFilter is null ||
            HistoryList is null)
            return;

        RefreshHistory();
    }

    private void RefreshHistory()
    {
        string search = HistorySearch.Text.Trim();

        string type =
            (HistoryTypeFilter.SelectedItem as ComboBoxItem)?
            .Content?.ToString() ?? "All events";

        IEnumerable<DetectionRecord> results = _history;

        if (type != "All events")
        {
            results = results.Where(
                x => x.Type.Equals(
                    type, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(search))
        {
            results = results.Where(
                x => x.Path.Contains(
                         search, StringComparison.OrdinalIgnoreCase) ||
                     x.Type.Contains(
                         search, StringComparison.OrdinalIgnoreCase));
        }

        HistoryList.ItemsSource = results.ToArray();
    }

    private void ClearLog_Click(object sender, RoutedEventArgs e)
    {
        _history.Clear();
        SaveHistory();
        DetectionLog.Items.Clear();
        RefreshHistory();
        RefreshActivityChart();
    }


    private void SaveHistory()
    {
        try
        {
            Directory.CreateDirectory(
                Path.GetDirectoryName(HistoryFile)!);

            File.WriteAllText(
                HistoryFile,
                JsonSerializer.Serialize(_history));
        }
        catch (Exception ex)
        {
            AddLog("Could not save history: " + ex.Message,
                Brushes.OrangeRed);
        }
    }

    private void LoadHistory()
    {
        try
        {
            if (!File.Exists(HistoryFile))
                return;

            var records = JsonSerializer.Deserialize<List<DetectionRecord>>(
                File.ReadAllText(HistoryFile));

            if (records != null)
                _history.AddRange(records.Take(2000));
        }
        catch (Exception ex)
        {
            AddLog("Could not load history: " + ex.Message,
                Brushes.OrangeRed);
        }
    }

    // CHART RANGE BUTTONS

    private void Range1Hour_Click(object sender, RoutedEventArgs e)
    {
        _chartRangeMinutes = 60;
        RefreshActivityChart();
    }

    private void Range2Hours_Click(object sender, RoutedEventArgs e)
    {
        _chartRangeMinutes = 120;
        RefreshActivityChart();
    }

    private void Range6Hours_Click(object sender, RoutedEventArgs e)
    {
        _chartRangeMinutes = 360;
        RefreshActivityChart();
    }

    // CHART

    private void RefreshActivityChart()
    {
        if (ActivityChart is null)
            return;

        ActivityChart.Children.Clear();

        DateTime now = DateTime.Now;

        DateTime currentBucket = new DateTime(
            now.Year, now.Month, now.Day,
            now.Hour, (now.Minute / 10) * 10, 0);

        int bucketCount = _chartRangeMinutes / 10;
        DateTime firstBucket =
            currentBucket.AddMinutes(-10 * (bucketCount - 1));

        int[] counts = new int[bucketCount];

        foreach (DetectionRecord record in _history)
        {
            double minutes =
                (record.Timestamp - firstBucket).TotalMinutes;

            int index = (int)Math.Floor(minutes / 10);

            if (index >= 0 && index < bucketCount)
                counts[index]++;
        }

        int maximum = Math.Max(1, counts.Max());

        StyleRangeButton(Range1Hour, _chartRangeMinutes == 60);
        StyleRangeButton(Range2Hours, _chartRangeMinutes == 120);
        StyleRangeButton(Range6Hours, _chartRangeMinutes == 360);

        double barWidth = _chartRangeMinutes switch
        {
            60 => 75,
            120 => 55,
            _ => 35
        };

        for (int i = 0; i < bucketCount; i++)
        {
            DateTime bucketTime =
                firstBucket.AddMinutes(i * 10);

            int count = counts[i];

            double barHeight =
                count == 0 ? 3 : Math.Max(8, 115.0 * count / maximum);

            var column = new StackPanel
            {
                Width = barWidth,
                Height = 170,
                Margin = new Thickness(3, 0, 3, 0),
                VerticalAlignment = VerticalAlignment.Bottom
            };

            var valueLabel = new TextBlock
            {
                Text = count.ToString(),
                Foreground = count > 0 ? AccentBrush : MutedBrush,
                FontSize = 11,
                TextAlignment = TextAlignment.Center,
                Margin = new Thickness(0, 0, 0, 5)
            };

            var barContainer = new Grid
            {
                Height = 120,
                VerticalAlignment = VerticalAlignment.Bottom
            };

            var bar = new Border
            {
                Height = barHeight,
                Width = Math.Max(12, barWidth - 24),
                Background = count > 0
                    ? AccentBrush
                    : new SolidColorBrush(Color.FromRgb(56, 56, 61)),
                CornerRadius = new CornerRadius(4, 4, 0, 0),
                VerticalAlignment = VerticalAlignment.Bottom,
                HorizontalAlignment = HorizontalAlignment.Center,
                ToolTip = $"{bucketTime:HH:mm}–" +
                          $"{bucketTime.AddMinutes(10):HH:mm}: " +
                          $"{count} detection(s)"
            };

            barContainer.Children.Add(bar);

            var timeLabel = new TextBlock
            {
                Text = bucketTime.ToString("HH:mm"),
                Foreground = MutedBrush,
                FontSize = 10,
                TextAlignment = TextAlignment.Center,
                Margin = new Thickness(0, 6, 0, 0)
            };

            column.Children.Add(valueLabel);
            column.Children.Add(barContainer);
            column.Children.Add(timeLabel);

            ActivityChart.Children.Add(column);
        }
    }

    private static void StyleRangeButton(Button button, bool selected)
    {
        button.Background = selected
            ? new SolidColorBrush(Color.FromRgb(234, 88, 12))
            : new SolidColorBrush(Color.FromRgb(41, 32, 26));

        button.Foreground = selected ? Brushes.White : AccentBrush;
    }

    // LOGGING

    private void AddLog(string message, Brush color)
    {
        DetectionLog.Items.Insert(0, new ListBoxItem
        {
            Content = message,
            Foreground = color
        });

        if (DetectionLog.Items.Count > 500)
            DetectionLog.Items.RemoveAt(DetectionLog.Items.Count - 1);
    }
    private void AddScannerLog(string message, Brush color)
    {
        if (ScannerLogList is null)
            return;

        string stamped = $"[{DateTime.Now:HH:mm:ss}] {message}";
        ScannerLogList.Items.Insert(0, new ListBoxItem
        {
            Content = stamped,
            Foreground = color
        });

        if (ScannerLogList.Items.Count > 500)
            ScannerLogList.Items.RemoveAt(ScannerLogList.Items.Count - 1);
    }

    private void ToggleBehaviorScanner_Click(object sender, RoutedEventArgs e)
    {
        if (_behaviorScanner.IsRunning)
        {
            _behaviorScanner.Stop();
            BehaviorScannerStatusText.Text = "Behavior Scanner: STOPPED";
            ToggleBehaviorScannerButton.Content = "Start behavior scanner";
            AddScannerLog("Behavior scanner stopped by user.", Brushes.DarkOrange);
        }
        else
        {
            _behaviorScanner.Start();
            BehaviorScannerStatusText.Text = "Behavior Scanner: RUNNING";
            ToggleBehaviorScannerButton.Content = "Stop behavior scanner";
            AddScannerLog("Behavior scanner started by user.", AccentBrush);
        }
    }

    private void ClearBehaviorScannerLog_Click(object sender, RoutedEventArgs e)
    {
        ScannerLogList.Items.Clear();
    }
    // NETWORK ALERTS

    private void Network_AlertReceived(object? sender, NetworkAlertEventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            _netTotal++;
            if (e.Severity == 1) _netHigh++;
            if (e.Direction is "Outbound" or "Internal") _netInside++;

            NetTotalCount.Text = _netTotal.ToString();
            NetHighCount.Text = _netHigh.ToString();
            NetInsideCount.Text = _netInside.ToString();

            Brush color = e.Severity switch
            {
                1 => Brushes.IndianRed,
                2 => AccentBrush,
                _ => InfoBrush
            };

            string line =
                $"[{e.Timestamp:HH:mm:ss}] " +
                $"{e.Direction,-8} " +
                $"{e.SourceIp,-15} -> {e.DestIp,-15} " +
                $"{e.Protocol,-5} {e.Signature}";

            NetworkList.Items.Insert(0, new ListBoxItem
            {
                Content = line,
                Foreground = color
            });

            if (NetworkList.Items.Count > 500)
                NetworkList.Items.RemoveAt(NetworkList.Items.Count - 1);
        });
    }

    private void Network_ListenerError(object? sender, string message)
    {
        Dispatcher.BeginInvoke(() =>
            AddLog("Network listener: " + message, Brushes.OrangeRed));
    }

    private void ClearNetwork_Click(object sender, RoutedEventArgs e)
    {
        NetworkList.Items.Clear();
        _netTotal = _netHigh = _netInside = 0;
        NetTotalCount.Text = "0";
        NetHighCount.Text = "0";
        NetInsideCount.Text = "0";
    }

    private static void ShowError(Exception ex)
    {
        MessageBox.Show(
            ex.Message,
            "Canary error",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
    }

    private void LoadHistoryFromLog()
    {
        try
        {
            // ReadAll() returns oldest first. Inserting each item at index 0 leaves the
            // newest on top, matching how live detections are inserted.
            foreach (var entry in _monitor.LoadAlertHistory().TakeLast(2000))
            {
                string action = entry.ChangeType.ToUpperInvariant();
                string detail = entry.OldRelativePath is null
                    ? entry.RelativePath
                    : $"{entry.OldRelativePath} → {entry.RelativePath}";
                DateTime local = entry.TimestampUtc.ToLocalTime();

                _history.Insert(0, new DetectionRecord
                {
                    Timestamp = local,
                    Type = action,
                    Path = detail
                });

                AddLog($"[{local:HH:mm:ss}] {action,-8} {detail}",
                       GetEventBrush(entry.ChangeType));
            }

            //_detectionCount = _history.Count;
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    private static Brush GetEventBrush(string changeType) =>
        Enum.TryParse<WatcherChangeTypes>(changeType, out var type)
            ? type switch
            {
                WatcherChangeTypes.Deleted => Brushes.IndianRed,
                WatcherChangeTypes.Renamed => Brushes.Gold,
                WatcherChangeTypes.Created => InfoBrush,
                _ => AccentBrush
            }
            : AccentBrush;

    // BROWSE OR TYPE DIALOG

    private string? PromptForRelativePath(
        string title,
        string instruction,
        bool? browseFolder = null)
    {
        var dialog = new Window
        {
            Title = title,
            Owner = this,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Width = 560,
            Height = 225,
            ResizeMode = ResizeMode.NoResize,
            Background = new SolidColorBrush(Color.FromRgb(31, 31, 35))
        };

        var panel = new StackPanel
        {
            Margin = new Thickness(20)
        };

        panel.Children.Add(new TextBlock
        {
            Text = instruction,
            Foreground = Brushes.White,
            TextWrapping = TextWrapping.Wrap
        });

        var pathRow = new Grid
        {
            Margin = new Thickness(0, 14, 0, 16)
        };

        pathRow.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = new GridLength(1, GridUnitType.Star)
        });

        pathRow.ColumnDefinitions.Add(new ColumnDefinition
        {
            Width = GridLength.Auto
        });

        var input = new TextBox
        {
            Padding = new Thickness(8),
            FontSize = 14,
            VerticalContentAlignment = VerticalAlignment.Center,
            Background = new SolidColorBrush(Color.FromRgb(20, 20, 22)),
            Foreground = Brushes.White,
            BorderBrush = new SolidColorBrush(Color.FromRgb(56, 56, 61)),
            CaretBrush = Brushes.White
        };

        Grid.SetColumn(input, 0);
        pathRow.Children.Add(input);

        if (browseFolder.HasValue)
        {
            var browse = new Button
            {
                Content = "Browse...",
                Margin = new Thickness(10, 0, 0, 0),
                Padding = new Thickness(12, 8, 12, 8),
                Background = new SolidColorBrush(Color.FromRgb(41, 32, 26)),
                Foreground = AccentBrush
            };

            browse.Click += (_, _) =>
            {
                string? selectedPath = null;

                if (browseFolder.Value)
                {
                    var folderDialog = new OpenFolderDialog
                    {
                        Title = "Select a folder",
                        InitialDirectory = _monitor.BaseDirectory,
                        Multiselect = false
                    };

                    if (folderDialog.ShowDialog(dialog) == true)
                        selectedPath = folderDialog.FolderName;
                }
                else
                {
                    var fileDialog = new OpenFileDialog
                    {
                        Title = "Select a file",
                        InitialDirectory = _monitor.BaseDirectory,
                        Filter = "All files (*.*)|*.*",
                        CheckFileExists = true,
                        Multiselect = false
                    };

                    if (fileDialog.ShowDialog(dialog) == true)
                        selectedPath = fileDialog.FileName;
                }

                if (selectedPath is null)
                    return;

                string relativePath = System.IO.Path.GetRelativePath(
                    _monitor.BaseDirectory, selectedPath);

                if (relativePath == ".." ||
                    relativePath.StartsWith(
                        ".." + System.IO.Path.DirectorySeparatorChar,
                        StringComparison.Ordinal) ||
                    System.IO.Path.IsPathRooted(relativePath))
                {
                    MessageBox.Show(
                        dialog,
                        "Please select a file or folder inside VirtualDemoEnvironment.",
                        "Invalid location",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                    return;
                }

                input.Text = relativePath;
            };

            Grid.SetColumn(browse, 1);
            pathRow.Children.Add(browse);
        }

        panel.Children.Add(pathRow);

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right
        };

        var cancel = new Button
        {
            Content = "Cancel",
            Padding = new Thickness(14, 8, 14, 8),
            Margin = new Thickness(0, 0, 10, 0),
            Background = new SolidColorBrush(Color.FromRgb(56, 56, 61)),
            Foreground = Brushes.White
        };

        cancel.Click += (_, _) => dialog.DialogResult = false;

        var confirm = new Button
        {
            Content = "Confirm",
            Padding = new Thickness(14, 8, 14, 8),
            Margin = new Thickness(0),
            Background = new SolidColorBrush(Color.FromRgb(234, 88, 12)),
            Foreground = Brushes.White
        };

        confirm.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(input.Text))
            {
                MessageBox.Show(
                    dialog,
                    "Please enter or select a path.",
                    "Missing path",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }

            dialog.DialogResult = true;
        };

        buttons.Children.Add(cancel);
        buttons.Children.Add(confirm);
        panel.Children.Add(buttons);

        dialog.Content = panel;
        input.Loaded += (_, _) => input.Focus();

        return dialog.ShowDialog() == true
            ? input.Text.Trim()
            : null;
    }

    // CLEANUP

    private void Window_Closed(object sender, EventArgs e)
    {
        _chartTimer.Stop();

        _monitor.DetectionOccurred -= Monitor_DetectionOccurred;
        _monitor.MonitoringChanged -= Monitor_MonitoringChanged;
        _monitor.WatcherError -= Monitor_WatcherError;

        _network.AlertReceived -= Network_AlertReceived;
        _network.ListenerError -= Network_ListenerError;
        _network.Dispose();

        _monitor.Dispose();
        _behaviorScanner.Dispose();
    }
}
