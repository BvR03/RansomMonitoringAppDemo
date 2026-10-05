using System;
using System.Collections.Generic;
using System.IO;

class Program
{
    // ---------------------------------------------------------
    // DEMO ENVIRONMENT
    // ---------------------------------------------------------

    static readonly string baseDirectory =
        Path.Combine(
            Environment.GetFolderPath(
                Environment.SpecialFolder.MyDocuments
            ),
            "VirtualDemoEnvironment"
        );

    // Individual files currently being monitored
    static readonly HashSet<string> monitoredFiles =
        new(StringComparer.OrdinalIgnoreCase);

    // Folders currently being monitored
    static readonly HashSet<string> monitoredFolders =
        new(StringComparer.OrdinalIgnoreCase);

    // Prevents duplicate FileSystemWatcher events
    static readonly Dictionary<string, DateTime> lastDetection =
        new(StringComparer.OrdinalIgnoreCase);

    // Temporarily ignore changes caused by our own application
    static readonly Dictionary<string, DateTime> ignoredChanges =
        new(StringComparer.OrdinalIgnoreCase);

    static readonly object fileLock = new();


    // ---------------------------------------------------------
    // MAIN
    // ---------------------------------------------------------

    static void Main()
    {
        Console.WriteLine(
            "=== Canary File Detection Demo ==="
        );

        // Create our isolated demo environment
        Directory.CreateDirectory(baseDirectory);

        Console.WriteLine(
            $"Demo environment: {baseDirectory}"
        );

        Console.WriteLine(
            "Monitoring active."
        );

        using FileSystemWatcher watcher =
            new FileSystemWatcher(baseDirectory);

        // Monitor everything inside subfolders too
        watcher.IncludeSubdirectories = true;

        watcher.NotifyFilter =
            NotifyFilters.LastWrite |
            NotifyFilters.FileName |
            NotifyFilters.Size |
            NotifyFilters.CreationTime;

        watcher.Changed += FileAltered;
        watcher.Created += FileAltered;
        watcher.Deleted += FileAltered;
        watcher.Renamed += FileRenamed;

        watcher.EnableRaisingEvents = true;

        ShowCommands();


        // -----------------------------------------------------
        // COMMAND LOOP
        // -----------------------------------------------------

        while (true)
        {
            Console.Write("\n> ");

            string? input = Console.ReadLine();

            if (string.IsNullOrWhiteSpace(input))
                continue;

            string[] parts =
                input.Split(' ', 2);

            string command =
                parts[0].ToLower();

            switch (command)
            {
                case "add":

                    if (parts.Length < 2)
                    {
                        Console.WriteLine(
                            "Usage: add <filename>"
                        );

                        break;
                    }

                    AddFile(parts[1]);

                    break;


                case "remove":

                    if (parts.Length < 2)
                    {
                        Console.WriteLine(
                            "Usage: remove <filename>"
                        );

                        break;
                    }

                    RemoveFile(parts[1]);

                    break;


                case "monitorfolder":

                    if (parts.Length < 2)
                    {
                        Console.WriteLine(
                            "Usage: monitorfolder <folder>"
                        );

                        break;
                    }

                    MonitorFolder(parts[1]);

                    break;


                case "removefolder":

                    if (parts.Length < 2)
                    {
                        Console.WriteLine(
                            "Usage: removefolder <folder>"
                        );

                        break;
                    }

                    RemoveFolder(parts[1]);

                    break;


                case "list":

                    ListFiles();

                    break;


                case "folders":

                    ListFolders();

                    break;


                case "status":

                    ShowStatus();

                    break;


                case "help":

                    ShowCommands();

                    break;


                case "exit":

                    Console.WriteLine(
                        "Stopping monitoring..."
                    );

                    return;


                default:

                    Console.WriteLine(
                        "Unknown command."
                    );

                    break;
            }
        }
    }


    // ---------------------------------------------------------
    // ADD FILE
    // ---------------------------------------------------------

    static void AddFile(string fileName)
    {
        try
        {
            string? filePath =
                GetSafePath(fileName);

            if (filePath == null)
                return;

            lock (fileLock)
            {
                if (monitoredFiles.Contains(filePath))
                {
                    Console.WriteLine(
                        $"{GetRelativePath(filePath)} " +
                        "is already being monitored."
                    );

                    return;
                }

                // It might already be covered by a folder.
                if (IsInsideMonitoredFolder(filePath))
                {
                    Console.WriteLine(
                        $"{GetRelativePath(filePath)} is already " +
                        "protected by a monitored folder."
                    );

                    return;
                }
            }

            string? directory =
                Path.GetDirectoryName(filePath);

            if (directory != null)
            {
                Directory.CreateDirectory(
                    directory
                );
            }


            // -------------------------------------------------
            // CREATE FILE IF IT DOESN'T EXIST
            // -------------------------------------------------

            if (!File.Exists(filePath))
            {
                // FileSystemWatcher will see us create the file,
                // so temporarily ignore our own filesystem event.
                lock (fileLock)
                {
                    ignoredChanges[filePath] =
                        DateTime.Now.AddSeconds(1);
                }

                File.WriteAllText(
                    filePath,
                    "Demo protected data"
                );

                Console.WriteLine(
                    $"Created: {GetRelativePath(filePath)}"
                );
            }
            else
            {
                Console.WriteLine(
                    $"Existing file found: " +
                    $"{GetRelativePath(filePath)}"
                );
            }

            lock (fileLock)
            {
                monitoredFiles.Add(filePath);
            }

            Console.WriteLine(
                $"Now monitoring: {GetRelativePath(filePath)}"
            );
        }
        catch (Exception ex)
        {
            Console.WriteLine(
                $"Could not add file: {ex.Message}"
            );
        }
    }


    // ---------------------------------------------------------
    // REMOVE FILE FROM MONITORING
    // ---------------------------------------------------------

    static void RemoveFile(string fileName)
    {
        try
        {
            string? filePath =
                GetSafePath(fileName);

            if (filePath == null)
                return;

            lock (fileLock)
            {
                if (!monitoredFiles.Remove(filePath))
                {
                    if (IsInsideMonitoredFolder(filePath))
                    {
                        Console.WriteLine(
                            $"{GetRelativePath(filePath)} is protected " +
                            "by a monitored folder."
                        );

                        Console.WriteLine(
                            "Remove that folder from monitoring first."
                        );

                        return;
                    }

                    Console.WriteLine(
                        $"{GetRelativePath(filePath)} " +
                        "was not being individually monitored."
                    );

                    return;
                }

                lastDetection.Remove(filePath);
                ignoredChanges.Remove(filePath);
            }

            Console.WriteLine(
                $"Stopped monitoring: " +
                $"{GetRelativePath(filePath)}"
            );

            // NOTE:
            // This does NOT delete the file.
            // It only stops monitoring it.
        }
        catch (Exception ex)
        {
            Console.WriteLine(
                $"Could not remove file: {ex.Message}"
            );
        }
    }


    // ---------------------------------------------------------
    // MONITOR FULL FOLDER
    // ---------------------------------------------------------

    static void MonitorFolder(string folderName)
    {
        try
        {
            string? folderPath =
                GetSafeFolderPath(folderName);

            if (folderPath == null)
                return;

            if (!Directory.Exists(folderPath))
            {
                Console.WriteLine(
                    $"Folder does not exist: {folderName}"
                );

                return;
            }

            lock (fileLock)
            {
                if (monitoredFolders.Contains(folderPath))
                {
                    Console.WriteLine(
                        $"{GetRelativePath(folderPath)} " +
                        "is already being monitored."
                    );

                    return;
                }

                monitoredFolders.Add(folderPath);
            }

            string[] files =
                Directory.GetFiles(
                    folderPath,
                    "*",
                    SearchOption.AllDirectories
                );

            Console.WriteLine();

            Console.WriteLine(
                "=== FOLDER MONITORING ==="
            );

            Console.WriteLine(
                $"Folder: {GetRelativePath(folderPath)}"
            );

            Console.WriteLine(
                $"Existing files: {files.Length}"
            );

            Console.WriteLine(
                "Recursive monitoring: YES"
            );

            Console.WriteLine(
                "New files: AUTOMATICALLY PROTECTED"
            );

            Console.WriteLine(
                "Folder monitoring enabled."
            );

            Console.WriteLine(
                "========================="
            );
        }
        catch (UnauthorizedAccessException)
        {
            Console.WriteLine(
                "Could not access one or more files in the folder."
            );
        }
        catch (Exception ex)
        {
            Console.WriteLine(
                $"Could not monitor folder: {ex.Message}"
            );
        }
    }


    // ---------------------------------------------------------
    // REMOVE FOLDER FROM MONITORING
    // ---------------------------------------------------------

    static void RemoveFolder(string folderName)
    {
        try
        {
            string? folderPath =
                GetSafeFolderPath(folderName);

            if (folderPath == null)
                return;

            lock (fileLock)
            {
                if (!monitoredFolders.Remove(folderPath))
                {
                    Console.WriteLine(
                        $"{GetRelativePath(folderPath)} " +
                        "was not being monitored."
                    );

                    return;
                }
            }

            Console.WriteLine(
                $"Stopped monitoring folder: " +
                $"{GetRelativePath(folderPath)}"
            );

            Console.WriteLine(
                "Files individually added with 'add' remain monitored."
            );
        }
        catch (Exception ex)
        {
            Console.WriteLine(
                $"Could not remove folder: {ex.Message}"
            );
        }
    }


    // ---------------------------------------------------------
    // LIST MONITORED FILES
    // ---------------------------------------------------------

    static void ListFiles()
    {
        Console.WriteLine();

        Console.WriteLine(
            "Individually monitored files:"
        );

        lock (fileLock)
        {
            if (monitoredFiles.Count == 0)
            {
                Console.WriteLine("None");
                return;
            }

            foreach (string file in monitoredFiles)
            {
                Console.WriteLine(
                    $" - {GetRelativePath(file)}"
                );
            }
        }
    }


    // ---------------------------------------------------------
    // LIST MONITORED FOLDERS
    // ---------------------------------------------------------

    static void ListFolders()
    {
        Console.WriteLine();

        Console.WriteLine(
            "Currently monitored folders:"
        );

        lock (fileLock)
        {
            if (monitoredFolders.Count == 0)
            {
                Console.WriteLine("None");
                return;
            }

            foreach (string folder in monitoredFolders)
            {
                Console.WriteLine(
                    $" - {GetRelativePath(folder)}"
                );
            }
        }
    }


    // ---------------------------------------------------------
    // STATUS
    // ---------------------------------------------------------

    static void ShowStatus()
    {
        int fileCount;
        int folderCount;

        lock (fileLock)
        {
            fileCount =
                monitoredFiles.Count;

            folderCount =
                monitoredFolders.Count;
        }

        Console.WriteLine();

        Console.WriteLine(
            "=== MONITOR STATUS ==="
        );

        Console.WriteLine(
            "Status: ACTIVE"
        );

        Console.WriteLine(
            $"Individual protected files: {fileCount}"
        );

        Console.WriteLine(
            $"Protected folders: {folderCount}"
        );

        Console.WriteLine(
            $"Environment: {baseDirectory}"
        );

        Console.WriteLine(
            "======================"
        );
    }


    // ---------------------------------------------------------
    // FILE CHANGE DETECTION
    // ---------------------------------------------------------

    static void FileAltered(
        object sender,
        FileSystemEventArgs e)
    {
        string filePath =
            Path.GetFullPath(e.FullPath);

        lock (fileLock)
        {
            // Ignore anything that isn't either:
            //
            // 1. An individually monitored file
            // 2. Inside a monitored folder
            //
            if (!IsProtected(filePath))
                return;

            // Ignore filesystem changes caused by ourselves
            if (ignoredChanges.TryGetValue(
                filePath,
                out DateTime ignoreUntil))
            {
                if (DateTime.Now <= ignoreUntil)
                {
                    return;
                }

                ignoredChanges.Remove(filePath);
            }
        }

        TriggerDetection(
            filePath,
            e.ChangeType
        );
    }


    // ---------------------------------------------------------
    // RENAME DETECTION
    // ---------------------------------------------------------

    static void FileRenamed(
        object sender,
        RenamedEventArgs e)
    {
        string oldPath =
            Path.GetFullPath(
                e.OldFullPath
            );

        string newPath =
            Path.GetFullPath(
                e.FullPath
            );

        bool oldIndividuallyMonitored;
        bool oldFolderProtected;
        bool newFolderProtected;

        lock (fileLock)
        {
            oldIndividuallyMonitored =
                monitoredFiles.Contains(oldPath);

            oldFolderProtected =
                IsInsideMonitoredFolder(oldPath);

            newFolderProtected =
                IsInsideMonitoredFolder(newPath);

            // Rename has nothing to do with anything protected.
            if (!oldIndividuallyMonitored &&
                !oldFolderProtected &&
                !newFolderProtected)
            {
                return;
            }

            // If this was individually monitored,
            // follow the file to its new name.
            if (oldIndividuallyMonitored)
            {
                monitoredFiles.Remove(oldPath);
                monitoredFiles.Add(newPath);

                lastDetection.Remove(oldPath);
                ignoredChanges.Remove(oldPath);
            }
        }

        Console.WriteLine();

        Console.WriteLine(
            "Protected file renamed:"
        );

        Console.WriteLine(
            $" Old: {GetRelativePath(oldPath)}"
        );

        Console.WriteLine(
            $" New: {GetRelativePath(newPath)}"
        );

        TriggerDetection(
            newPath,
            WatcherChangeTypes.Renamed
        );
    }


    // ---------------------------------------------------------
    // CHECK WHETHER FILE IS PROTECTED
    // ---------------------------------------------------------

    static bool IsProtected(string filePath)
    {
        if (monitoredFiles.Contains(filePath))
            return true;

        return IsInsideMonitoredFolder(filePath);
    }


    // ---------------------------------------------------------
    // CHECK MONITORED FOLDERS
    // ---------------------------------------------------------

    static bool IsInsideMonitoredFolder(
        string filePath)
    {
        string fullFilePath =
            Path.GetFullPath(filePath);

        foreach (string folder in monitoredFolders)
        {
            string relative =
                Path.GetRelativePath(
                    folder,
                    fullFilePath
                );

            // Same path or something underneath the folder
            if (relative == ".")
                return true;

            if (!relative.Equals("..") &&
                !relative.StartsWith(
                    $"..{Path.DirectorySeparatorChar}"
                ) &&
                !Path.IsPathRooted(relative))
            {
                return true;
            }
        }

        return false;
    }


    // ---------------------------------------------------------
    // DETECTION CONTROL
    // ---------------------------------------------------------

    static void TriggerDetection(
        string filePath,
        WatcherChangeTypes changeType)
    {
        lock (fileLock)
        {
            // FileSystemWatcher can fire several events
            // for one actual action.
            if (lastDetection.TryGetValue(
                filePath,
                out DateTime previousDetection))
            {
                double milliseconds =
                    (DateTime.Now - previousDetection)
                    .TotalMilliseconds;

                if (milliseconds < 500)
                {
                    return;
                }
            }

            lastDetection[filePath] =
                DateTime.Now;
        }

        DetectionResponse(
            filePath,
            changeType
        );
    }


    // ---------------------------------------------------------
    // DETECTION RESPONSE
    // ---------------------------------------------------------

    static void DetectionResponse(
        string filePath,
        WatcherChangeTypes changeType)
    {
        Console.WriteLine();
        Console.WriteLine();

        Console.WriteLine(
            "=== DETECTION RESPONSE ==="
        );

        Console.WriteLine(
            $"File: {GetRelativePath(filePath)}"
        );

        Console.WriteLine(
            $"Detected action: {changeType}"
        );

        Console.WriteLine(
            $"Time: {DateTime.Now}"
        );

        Console.WriteLine(
            "Potential unauthorized file modification detected!"
        );

        Console.WriteLine(
            "=========================="
        );

        Console.Write("> ");

        /*
         * Future defensive actions can go here:
         *
         * - Create incident log
         * - Verify file hash
         * - Alert administrator
         * - Restore backup
         * - Detect modification bursts
         * - Disconnect from network
         * - Shut down application
         */
    }


    // ---------------------------------------------------------
    // SAFE FILE PATH HANDLING
    // ---------------------------------------------------------

    static string? GetSafePath(
        string input)
    {
        input =
            input.Trim().Trim('"');

        // Allow both:
        //
        // Fontys/PentestingReport.docx
        //
        // and:
        //
        // Fontys\PentestingReport.docx

        input = input.Replace(
            '/',
            Path.DirectorySeparatorChar
        );

        string fullPath =
            Path.GetFullPath(
                Path.Combine(
                    baseDirectory,
                    input
                )
            );

        string relativePath =
            Path.GetRelativePath(
                baseDirectory,
                fullPath
            );

        // Prevent paths such as:
        //
        // ../../something.txt
        //
        // from escaping VirtualDemoEnvironment.

        if (
            relativePath == ".." ||
            relativePath.StartsWith(
                $"..{Path.DirectorySeparatorChar}"
            ) ||
            Path.IsPathRooted(relativePath)
        )
        {
            Console.WriteLine(
                "Invalid file location."
            );

            return null;
        }

        return fullPath;
    }


    // ---------------------------------------------------------
    // SAFE FOLDER PATH HANDLING
    // ---------------------------------------------------------

    static string? GetSafeFolderPath(
        string input)
    {
        input =
            input.Trim().Trim('"');

        input = input.Replace(
            '/',
            Path.DirectorySeparatorChar
        );

        string fullPath =
            Path.GetFullPath(
                Path.Combine(
                    baseDirectory,
                    input
                )
            );

        string relativePath =
            Path.GetRelativePath(
                baseDirectory,
                fullPath
            );

        // Prevent:
        //
        // ..
        // ../
        // ../../Documents
        //
        // etc.

        if (
            relativePath == ".." ||
            relativePath.StartsWith(
                $"..{Path.DirectorySeparatorChar}"
            ) ||
            Path.IsPathRooted(relativePath)
        )
        {
            Console.WriteLine(
                "Invalid folder location."
            );

            return null;
        }

        return fullPath;
    }


    // ---------------------------------------------------------
    // FRIENDLY RELATIVE PATH
    // ---------------------------------------------------------

    static string GetRelativePath(
        string filePath)
    {
        return Path.GetRelativePath(
            baseDirectory,
            filePath
        );
    }


    // ---------------------------------------------------------
    // HELP
    // ---------------------------------------------------------

    static void ShowCommands()
    {
        Console.WriteLine();

        Console.WriteLine(
            "Commands:"
        );

        Console.WriteLine(
            " add <filename>           Add/create a monitored file"
        );

        Console.WriteLine(
            " remove <filename>        Stop monitoring a file"
        );

        Console.WriteLine(
            " monitorfolder <folder>   Monitor an entire folder recursively"
        );

        Console.WriteLine(
            " removefolder <folder>    Stop monitoring a folder"
        );

        Console.WriteLine(
            " list                     Show individually monitored files"
        );

        Console.WriteLine(
            " folders                  Show monitored folders"
        );

        Console.WriteLine(
            " status                   Show monitoring status"
        );

        Console.WriteLine(
            " help                     Show commands"
        );

        Console.WriteLine(
            " exit                     Stop the application"
        );
    }
}