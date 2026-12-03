using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace CanaryDetection.Services;

public sealed class DetectionEventArgs : EventArgs
{
    public string RelativePath { get; }
    public WatcherChangeTypes ChangeType { get; }
    public DateTime Timestamp { get; }
    public string? OldRelativePath { get; }

    public DetectionEventArgs(string relativePath, WatcherChangeTypes changeType, DateTime timestamp, string? oldRelativePath = null)
    {
        RelativePath = relativePath;
        ChangeType = changeType;
        Timestamp = timestamp;
        OldRelativePath = oldRelativePath;
    }
}

public sealed class FileMonitorService : IDisposable
{
    private readonly string _baseDirectory;
    private readonly HashSet<string> _monitoredFiles = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _monitoredFolders = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _lastDetection = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _ignoredChanges = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _sync = new();
    private FileSystemWatcher? _watcher;
    private bool _disposed;

    public event EventHandler<DetectionEventArgs>? DetectionOccurred;
    public event EventHandler? MonitoringChanged;
    public event EventHandler<ErrorEventArgs>? WatcherError;

    public string BaseDirectory => _baseDirectory;
    public bool IsRunning => _watcher?.EnableRaisingEvents == true;
    public int ProtectedFileCount { get { lock (_sync) return _monitoredFiles.Count; } }
    public int ProtectedFolderCount { get { lock (_sync) return _monitoredFolders.Count; } }
    public IReadOnlyList<string> MonitoredFiles { get { lock (_sync) return _monitoredFiles.Select(GetRelativePath).ToArray(); } }
    public IReadOnlyList<string> MonitoredFolders { get { lock (_sync) return _monitoredFolders.Select(GetRelativePath).ToArray(); } }
    private readonly AlertLogger _alertLogger = new();

    public IReadOnlyList<AlertEntry> LoadAlertHistory() => _alertLogger.ReadAll();

    public FileMonitorService(string? baseDirectory = null)
    {
        _baseDirectory = Path.GetFullPath(baseDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "VirtualDemoEnvironment"));
        Directory.CreateDirectory(_baseDirectory);
    }

    public void Start()
    {
        ThrowIfDisposed();
        //_alertLogger.ReadAll(); // Read all existing logs
        if (_watcher is not null) { _watcher.EnableRaisingEvents = true; MonitoringChanged?.Invoke(this, EventArgs.Empty); return; }
        var watcher = new FileSystemWatcher(_baseDirectory)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.CreationTime,
            InternalBufferSize = 32 * 1024
        };
        watcher.Changed += OnAltered;
        watcher.Created += OnAltered;
        watcher.Deleted += OnAltered;
        watcher.Renamed += OnRenamed;
        watcher.Error += OnError;
        _watcher = watcher;
        watcher.EnableRaisingEvents = true;
        MonitoringChanged?.Invoke(this, EventArgs.Empty);
    }

    public void Stop()
    {
        if (_watcher is null) return;
        _watcher.EnableRaisingEvents = false;
        MonitoringChanged?.Invoke(this, EventArgs.Empty);
    }

    public bool AddFile(string relativeFileName)
    {
        ThrowIfDisposed();
        var path = ResolveSafePath(relativeFileName, allowRoot: false);
        lock (_sync)
        {
            if (_monitoredFiles.Contains(path) || IsInsideMonitoredFolder(path)) return false;
        }
        var directory = Path.GetDirectoryName(path);
        if (directory is not null) Directory.CreateDirectory(directory);
        if (!File.Exists(path))
        {
            lock (_sync) _ignoredChanges[path] = DateTime.UtcNow.AddSeconds(1);
            File.WriteAllText(path, "Demo protected data");
        }
        bool added;
        lock (_sync) added = _monitoredFiles.Add(path);
        if (added) MonitoringChanged?.Invoke(this, EventArgs.Empty);
        return added;
    }

    public bool RemoveFile(string relativeFileName)
    {
        ThrowIfDisposed();
        var path = ResolveSafePath(relativeFileName, allowRoot: false);
        bool removed;
        lock (_sync)
        {
            removed = _monitoredFiles.Remove(path);
            if (removed) { _lastDetection.Remove(path); _ignoredChanges.Remove(path); }
        }
        if (removed) MonitoringChanged?.Invoke(this, EventArgs.Empty);
        return removed;
    }

    public bool MonitorFolder(string relativeFolderName)
    {
        ThrowIfDisposed();
        var path = ResolveSafePath(relativeFolderName, allowRoot: true);
        if (!Directory.Exists(path)) throw new DirectoryNotFoundException($"Folder not found: {relativeFolderName}");
        bool added;
        lock (_sync) added = _monitoredFolders.Add(path);
        if (added) MonitoringChanged?.Invoke(this, EventArgs.Empty);
        return added;
    }

    public bool RemoveFolder(string relativeFolderName)
    {
        ThrowIfDisposed();
        var path = ResolveSafePath(relativeFolderName, allowRoot: true);
        bool removed;
        lock (_sync) removed = _monitoredFolders.Remove(path);
        if (removed) MonitoringChanged?.Invoke(this, EventArgs.Empty);
        return removed;
    }

    public string GetRelativePath(string fullPath) => Path.GetRelativePath(_baseDirectory, fullPath);

    private string ResolveSafePath(string input, bool allowRoot)
    {
        if (string.IsNullOrWhiteSpace(input)) throw new ArgumentException("A relative path is required.", nameof(input));
        input = input.Trim().Trim('"').Replace('/', Path.DirectorySeparatorChar).Replace('\\', Path.DirectorySeparatorChar);
        var full = Path.GetFullPath(Path.Combine(_baseDirectory, input));
        var relative = Path.GetRelativePath(_baseDirectory, full);
        if (relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) || Path.IsPathRooted(relative) || (!allowRoot && relative == "."))
            throw new ArgumentException("Path must stay inside VirtualDemoEnvironment.", nameof(input));
        return full;
    }

    private bool IsInsideMonitoredFolder(string filePath)
    {
        foreach (var folder in _monitoredFolders)
        {
            var relative = Path.GetRelativePath(folder, filePath);
            if (relative == "." || (relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) && !Path.IsPathRooted(relative)))
                return true;
        }
        return false;
    }

    private bool IsProtected(string path) => _monitoredFiles.Contains(path) || IsInsideMonitoredFolder(path);

    private void OnAltered(object sender, FileSystemEventArgs e)
    {
        var path = Path.GetFullPath(e.FullPath);
        lock (_sync)
        {
            if (!IsProtected(path)) return;
            if (_ignoredChanges.TryGetValue(path, out var until))
            {
                _ignoredChanges.Remove(path);
                if (DateTime.UtcNow <= until) return;
            }
        }
        TriggerDetection(path, e.ChangeType);
    }

    private void OnRenamed(object sender, RenamedEventArgs e)
    {
        var oldPath = Path.GetFullPath(e.OldFullPath);
        var newPath = Path.GetFullPath(e.FullPath);
        bool movedIndividual;
        lock (_sync)
        {
            movedIndividual = _monitoredFiles.Contains(oldPath);
            if (!movedIndividual && !IsInsideMonitoredFolder(oldPath) && !IsInsideMonitoredFolder(newPath)) return;
            if (movedIndividual)
            {
                _monitoredFiles.Remove(oldPath);
                _monitoredFiles.Add(newPath);
                _lastDetection.Remove(oldPath);
                _ignoredChanges.Remove(oldPath);
            }
        }
        if (movedIndividual) MonitoringChanged?.Invoke(this, EventArgs.Empty);
        TriggerDetection(newPath, WatcherChangeTypes.Renamed, GetRelativePath(oldPath));
    }

    private void TriggerDetection(string path, WatcherChangeTypes type, string? oldRelativePath = null)
    {
        var now = DateTime.UtcNow;
        lock (_sync)
        {
            if (_lastDetection.TryGetValue(path, out var previous) && (now - previous).TotalMilliseconds < 500) return;
            _lastDetection[path] = now;
        }

        var relativePath = GetRelativePath(path);

        try
        {
            
            _alertLogger.Append(new AlertEntry(now, relativePath, type.ToString(), oldRelativePath));
        }
        catch (IOException) { }

        DetectionOccurred?.Invoke(this, new DetectionEventArgs(GetRelativePath(path), type, DateTime.Now, oldRelativePath));
    }

    private void OnError(object sender, ErrorEventArgs e) => WatcherError?.Invoke(this, e);
    private void ThrowIfDisposed() { if (_disposed) throw new ObjectDisposedException(nameof(FileMonitorService)); }
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _watcher?.Dispose();
        _watcher = null;
    }
}
