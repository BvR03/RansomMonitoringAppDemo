using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;

namespace CanaryDetection.Services
{
    public sealed class RansomBehaviorScanner : IDisposable
    {
        private readonly string _watchDir;
        private readonly string[] _targetExtensions;
        private readonly int _thresholdCount;
        private readonly double _timeWindowSeconds;
        private readonly bool _enableNetworkIsolation;

        private readonly List<DateTime> _recentModifications = new();
        private readonly object _lockObj = new();
        private FileSystemWatcher? _watcher;

        public event Action<string>? LogMessage;
        public event Action<string>? CriticalAlert;

        public bool IsRunning => _watcher?.EnableRaisingEvents == true;

        public RansomBehaviorScanner(
            string? watchDir = null,
            IEnumerable<string>? targetExtensions = null,
            int thresholdCount = 10,
            double timeWindowSeconds = 2.0,
            bool enableNetworkIsolation = false)
        {
            _watchDir = watchDir ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            _targetExtensions = (targetExtensions ?? new[]
            {
                ".docx", ".xlsx", ".pdf", ".txt", ".pptx", ".csv", ".jpg", ".sql", ".txt.LOCKED", ".LOCKED"
            }).Select(ext => ext.ToLowerInvariant()).ToArray();

            _thresholdCount = thresholdCount;
            _timeWindowSeconds = timeWindowSeconds;
            _enableNetworkIsolation = enableNetworkIsolation;
        }

        public void Start()
        {
            if (IsRunning || !Directory.Exists(_watchDir))
                return;

            _watcher = new FileSystemWatcher
            {
                Path = _watchDir,
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite
            };

            _watcher.Created += OnFileActivity;
            _watcher.Changed += OnFileActivity;
            _watcher.Renamed += OnFileRenamed;
            _watcher.EnableRaisingEvents = true;

            LogMessage?.Invoke($"[SCANNER] Started on: {_watchDir}");
        }

        public void Stop()
        {
            if (_watcher is null)
                return;

            _watcher.EnableRaisingEvents = false;
            _watcher.Created -= OnFileActivity;
            _watcher.Changed -= OnFileActivity;
            _watcher.Renamed -= OnFileRenamed;
            _watcher.Dispose();
            _watcher = null;

            LogMessage?.Invoke("[SCANNER] Stopped.");
        }

        private void OnFileActivity(object sender, FileSystemEventArgs e)
        {
            RecordModification(e.FullPath);
        }

        private void OnFileRenamed(object sender, RenamedEventArgs e)
        {
            if (Directory.Exists(e.FullPath))
                return;

            string oldExt = Path.GetExtension(e.OldFullPath)?.ToLowerInvariant() ?? "";
            string newExt = Path.GetExtension(e.FullPath)?.ToLowerInvariant() ?? "";

            bool matchesOld = !string.IsNullOrEmpty(oldExt) && _targetExtensions.Contains(oldExt);
            bool matchesNew = !string.IsNullOrEmpty(newExt) && _targetExtensions.Contains(newExt);

            if (!matchesOld && !matchesNew)
                return;

            LogMessage?.Invoke($"[RENAME] {e.OldFullPath} -> {e.FullPath}");
            RecordModification(e.FullPath);
        }

        private void RecordModification(string filePath)
        {
            if (Directory.Exists(filePath))
                return;

            string? ext = Path.GetExtension(filePath)?.ToLowerInvariant();
            if (string.IsNullOrEmpty(ext) || !_targetExtensions.Contains(ext))
                return;

            DateTime now = DateTime.UtcNow;
            LogMessage?.Invoke($"[ACTIVITY] {filePath}");

            bool triggered = false;
            int countInWindow = 0;

            lock (_lockObj)
            {
                _recentModifications.Add(now);
                _recentModifications.RemoveAll(t => (now - t).TotalSeconds > _timeWindowSeconds);

                if (_recentModifications.Count >= _thresholdCount)
                {
                    countInWindow = _recentModifications.Count;
                    _recentModifications.Clear();
                    triggered = true;
                }
            }

            if (triggered)
            {
                string alert = $"Rapid activity: {countInWindow} files in {_timeWindowSeconds}s.";
                CriticalAlert?.Invoke(alert);

                if (_enableNetworkIsolation)
                    TriggerNetworkIsolation();
            }
        }

        private void TriggerNetworkIsolation()
        {
            LogMessage?.Invoke("[DEFENCE] Emergency network isolation started...");

            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus == OperationalStatus.Up &&
                        ni.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                    {
                        LogMessage?.Invoke($"[ACTION] Disabling interface: {ni.Name}");

                        var psi = new ProcessStartInfo
                        {
                            FileName = "netsh",
                            Arguments = $"interface set interface \"{ni.Name}\" admin=disabled",
                            CreateNoWindow = true,
                            UseShellExecute = false
                        };
                        Process.Start(psi)?.WaitForExit();
                    }
                }

                string logMessage =
                    $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] CRITICAL BEHAVIORAL ALERT: Mass file modification rate exceeded. Network isolated.\n";
                File.AppendAllText("security_incident.log", logMessage);
            }
            catch (Exception ex)
            {
                LogMessage?.Invoke($"[ERROR] Network isolation failed: {ex.Message}");
            }
        }

        public void Dispose()
        {
            Stop();
        }
    }
}