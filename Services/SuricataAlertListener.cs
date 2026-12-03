using System;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace CanaryDetection.Services;

// One Suricata alert, pulled out of the EVE JSON that pfSense sends over syslog.
public sealed class NetworkAlertEventArgs : EventArgs
{
    public DateTime Timestamp { get; init; }
    public int Severity { get; init; }          // 1 = high, 2 = medium, 3 = low
    public string Signature { get; init; } = "";
    public string Category { get; init; } = "";
    public string SourceIp { get; init; } = "";
    public string DestIp { get; init; } = "";
    public string Protocol { get; init; } = "";
    public string Interface { get; init; } = "";  // vmx0 = WORKER2, vmx1 = WAN, ...
    public long SignatureId { get; init; }
    public long FlowId { get; init; }             // used to drop duplicate copies

    public string Direction { get; init; } = "";  // Inbound / Outbound / Internal
}

// Listens on UDP 514 for the syslog that pfSense sends, keeps only the Suricata
// alert lines, and raises AlertReceived for each one. Runs in the background.
public sealed class SuricataAlertListener : IDisposable
{
    private readonly int _port;
    private UdpClient? _client;
    private CancellationTokenSource? _cts;

    // Remember the last few flow ids so the same alert seen on two interfaces
    // (e.g. WAN and WORKER2) is only shown once.
    private readonly System.Collections.Generic.HashSet<string> _recent = new();
    private readonly System.Collections.Generic.Queue<string> _recentOrder = new();

    public event EventHandler<NetworkAlertEventArgs>? AlertReceived;
    public event EventHandler<string>? ListenerError;

    public bool IsRunning { get; private set; }

    public SuricataAlertListener(int port = 514) => _port = port;

    public void Start()
    {
        if (IsRunning) return;

        _cts = new CancellationTokenSource();
        _client = new UdpClient(_port);          // binds to 0.0.0.0:514
        IsRunning = true;

        _ = Task.Run(() => ListenLoop(_cts.Token));
    }

    private async Task ListenLoop(CancellationToken token)
    {
        while (!token.IsCancellationRequested && _client != null)
        {
            try
            {
                UdpReceiveResult result = await _client.ReceiveAsync(token);
                string message = Encoding.UTF8.GetString(result.Buffer);
                HandleMessage(message);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                ListenerError?.Invoke(this, ex.Message);
            }
        }
    }

    private void HandleMessage(string raw)
    {
        // A syslog line looks like:
        //   <134>Dec  1 19:52:24 suricata[36189]: {"timestamp":"...","event_type":"alert",...}
        // The JSON part starts at the first '{'. The short text line (the other
        // copy Suricata sends) has no '{', so it is skipped here.
        int brace = raw.IndexOf('{');
        if (brace < 0) return;

        string json = raw.Substring(brace);

        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;

            if (GetString(root, "event_type") != "alert")
                return;

            JsonElement alert = root.TryGetProperty("alert", out var a) ? a : default;

            long flowId = GetLong(root, "flow_id");
            long sid = GetLong(alert, "signature_id");
            string srcIp = GetString(root, "src_ip");
            string dstIp = GetString(root, "dest_ip");

            // Drop the duplicate copy of the same alert (same flow + rule + src).
            string key = $"{flowId}-{sid}-{srcIp}";
            if (IsDuplicate(key)) return;

            var args = new NetworkAlertEventArgs
            {
                Timestamp   = ParseTime(root),
                SourceIp    = srcIp,
                DestIp      = dstIp,
                Protocol    = GetString(root, "proto"),
                Interface   = GetString(root, "in_iface"),
                Signature   = GetString(alert, "signature"),
                Category    = GetString(alert, "category"),
                Severity    = (int)GetLong(alert, "severity"),
                SignatureId = sid,
                FlowId      = flowId,
                Direction   = Classify(srcIp, dstIp)
            };

            AlertReceived?.Invoke(this, args);
        }
        catch (JsonException)
        {
            // Not a clean JSON alert line; ignore it.
        }
    }

    // Company networks = HOME_NET. Everything else is outside.
    private static bool IsHome(string ip) =>
        ip.StartsWith("192.168.99.") ||
        ip.StartsWith("192.168.11.") ||
        ip.StartsWith("192.168.12.") ||
        ip.StartsWith("192.168.13.");

    private static string Classify(string src, string dst)
    {
        bool srcHome = IsHome(src);
        bool dstHome = IsHome(dst);

        if (!srcHome && dstHome) return "Inbound";    // outside -> us
        if (srcHome && !dstHome) return "Outbound";   // us -> outside (C2, theft)
        if (srcHome && dstHome)  return "Internal";   // worker -> worker (spreading)
        return "External";
    }

    private bool IsDuplicate(string key)
    {
        if (_recent.Contains(key)) return true;

        _recent.Add(key);
        _recentOrder.Enqueue(key);

        if (_recentOrder.Count > 200)
            _recent.Remove(_recentOrder.Dequeue());

        return false;
    }

    private static DateTime ParseTime(JsonElement root)
    {
        if (root.TryGetProperty("timestamp", out var t) &&
            DateTimeOffset.TryParse(t.GetString(), out var dto))
            return dto.LocalDateTime;

        return DateTime.Now;
    }

    private static string GetString(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object &&
        e.TryGetProperty(name, out var v) &&
        v.ValueKind == JsonValueKind.String
            ? v.GetString() ?? "" : "";

    private static long GetLong(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object &&
        e.TryGetProperty(name, out var v) &&
        v.ValueKind == JsonValueKind.Number
            ? v.GetInt64() : 0;

    public void Stop()
    {
        IsRunning = false;
        _cts?.Cancel();
        _client?.Close();
        _client?.Dispose();
        _client = null;
    }

    public void Dispose() => Stop();
}
