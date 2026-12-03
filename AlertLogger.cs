using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace CanaryDetection
{
    public sealed class AlertLogger
    {
        public string DirectoryPath { get; }
        private readonly string _filePath;
        private readonly object _fileLock = new();
        private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };

        public AlertLogger(string? directory = null)
        {
            DirectoryPath = Path.GetFullPath(directory ??
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                             "CanaryDetection", "logs"));
            Directory.CreateDirectory(DirectoryPath);
            _filePath = Path.Combine(DirectoryPath, "alerts.jsonl");
        }

        public bool IsLogPath(string path) => IsSameOrUnder(DirectoryPath, path);

        public static bool IsSameOrUnder(string parent, string child)
        {
            var p = Path.TrimEndingDirectorySeparator(Path.GetFullPath(parent));
            var c = Path.TrimEndingDirectorySeparator(Path.GetFullPath(child));
            return c.Equals(p, StringComparison.OrdinalIgnoreCase)
                || c.StartsWith(p + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        public void Append(AlertEntry entry)
        {
            var line = JsonSerializer.Serialize(entry, Json);
            lock (_fileLock)
            {
                File.AppendAllText(_filePath, line + Environment.NewLine);
            }
        }

        public IReadOnlyList<AlertEntry> ReadAll()
        {
            lock (_fileLock)
            {
                if (!File.Exists(_filePath)) return Array.Empty<AlertEntry>();

                var result = new List<AlertEntry>();
                foreach (var line in File.ReadLines(_filePath))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        var entry = JsonSerializer.Deserialize<AlertEntry>(line, Json);
                        if (entry != null) result.Add(entry);
                    }
                    catch (JsonException) { /* skip a corrupt line instead of losing the whole log */ }
                }
                return result;
            }
        }
    }

    public record AlertEntry(
    DateTime TimestampUtc,
    string RelativePath,
    string ChangeType,
    string? OldRelativePath);
}
