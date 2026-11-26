
using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;


public class DefenderMonitor
{
	private EventLogWatcher? watcher;

	// Remember malware detections
	private HashSet<string> detectedIds = new HashSet<string>();

	// This allows the main app to receive our trigger
	public event Action? RansomwareCheckRequested;

	public event Action<string>? DefenderEventReceived;

	public void Start()
	{
		string logName = "Microsoft-Windows-Windows Defender/Operational";

		string filter = "*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=1015 or EventID=1121 or EventID=5001 or EventID=5007)]]";

		var query = new EventLogQuery(logName, PathType.LogName, filter);

		watcher = new EventLogWatcher(query);
		watcher.EventRecordWritten += OnDefenderEvent;
		watcher.Enabled = true;

		Console.WriteLine("Defender listener started!");
	}

	private void OnDefenderEvent(object? sender, EventRecordWrittenEventArgs e)
	{
		if (e.EventException != null)
		{
			Console.WriteLine("Listener error: " + e.EventException.Message);
			return;
		}

		if (e.EventRecord == null)
			return;

		try
		{
			using var record = e.EventRecord;

			XDocument xml = XDocument.Parse(record.ToXml());

			int eventId = record.Id;

			string detectionId = GetField(xml, "Detection ID");
			string threat = GetField(xml, "Threat Name");
			string severity = GetField(xml, "Severity Name");
			string filePath = GetField(xml, "Path");
			string action = GetField(xml, "Action Name");
			string errorCode = GetField(xml, "Error Code");

			bool triggerChecks = false;

			Console.WriteLine();
			Console.WriteLine("================================");
			Console.WriteLine("Event ID: " + eventId);
			Console.WriteLine("Time: " + record.TimeCreated);

			switch (eventId)
			{
				case 1116:
					Console.WriteLine("MALWARE DETECTED!");
					Console.WriteLine("Threat: " + threat);
					Console.WriteLine("Severity: " + severity);
					Console.WriteLine("File: " + filePath);

					if (detectionId != "Unknown")
					{
						detectedIds.Add(detectionId);
					}

					triggerChecks = true;
					break;

				case 1117:
					Console.WriteLine("DEFENDER ACTION TAKEN");
					Console.WriteLine("Threat: " + threat);
					Console.WriteLine("File: " + filePath);
					Console.WriteLine("Action: " + action);
					Console.WriteLine("Error code: " + errorCode);

					if (detectionId != "Unknown" &&
						detectedIds.Contains(detectionId))
					{
						Console.WriteLine("Matching detection: FOUND");
					}
					else
					{
						Console.WriteLine("Matching detection: NOT SEEN");
					}

					bool success = errorCode == "0x00000000";

					if (success)
					{
						Console.WriteLine("Defender reported action success.");

						if (action == "Allow" ||
							action == "No action" ||
							action == "None")
						{
							Console.WriteLine("WARNING: Threat was not blocked.");
							triggerChecks = true;
						}
					}
					else
					{
						Console.WriteLine("WARNING: Action success not confirmed.");
						triggerChecks = true;
					}

					break;

				case 1118:
					Console.WriteLine("WARNING: Defender action failed!");
					triggerChecks = true;
					break;

				case 1119:
					Console.WriteLine("CRITICAL: Defender action failed!");
					triggerChecks = true;
					break;

				case 1015:
					Console.WriteLine("Suspicious behavior detected!");
					triggerChecks = true;
					break;

				case 1121:
					Console.WriteLine("ASR rule blocked activity.");
					break;

				case 5001:
					Console.WriteLine("WARNING: Real-time protection disabled!");
					triggerChecks = true;
					break;

				case 5007:
					Console.WriteLine("Defender settings changed.");
					break;
			}



			if (eventId == 1116)
			{
				DefenderEventReceived?.Invoke(
					$"DEFENDER 1116: MALWARE DETECTED\n" +
					$"Threat: {threat}\n" +
					$"Severity: {severity}\n" +
					$"File: {filePath}");
			}
			else if (eventId == 1117)
			{
				string matching = detectionId != "Unknown" &&
					detectedIds.Contains(detectionId)
					? "FOUND" : "NOT SEEN";

				string status = errorCode == "0x00000000"
					? "Defender reported action success"
					: "Action success not confirmed";

				DefenderEventReceived?.Invoke(
					$"DEFENDER 1117: ACTION TAKEN\n" +
					$"Threat: {threat}\n" +
					$"File: {filePath}\n" +
					$"Action: {action}\n" +
					$"Error code: {errorCode}\n" +
					$"Matching detection: {matching}\n" +
					status);
			}

			if (triggerChecks)
			{
				Console.WriteLine("Requesting ransomware checks...");

				// Send a message to Program.cs
				RansomwareCheckRequested?.Invoke();
			}

			Console.WriteLine("================================");
		}
		catch (Exception error)
		{
			Console.WriteLine("Error reading event: " + error.Message);
		}
	}

	public void Stop()
	{
		if (watcher != null)
		{
			watcher.Enabled = false;
			watcher.Dispose();
			watcher = null;
		}
	}

	// Read a field from the Defender event
	private static string GetField(XDocument xml, string fieldName)
	{
		foreach (var item in xml.Descendants())
		{
			if (item.Name.LocalName == "Data" &&
				(string?)item.Attribute("Name") == fieldName)
			{
				return item.Value;
			}
		}

		return "Unknown";
	}
}
