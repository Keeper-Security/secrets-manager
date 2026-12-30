// A Windows service host for test/windows/run_cache_scenarios.ps1. The script builds this file with the
// C# 5 compiler of the .NET Framework and registers the program as a service that logs on as a standard
// user. When the service starts, it runs one wrapper .cmd file. The wrapper writes the scenario output and
// the exit code to its own log file. The script stops and deletes the service after the wrapper ends.
//
//   cache_scenario_service.exe SERVICE_NAME WRAPPER_CMD HOST_LOG
//
// HOST_LOG gets the messages of the service host itself, for example when the wrapper cannot start.
using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;

public sealed class CacheScenarioService : ServiceBase
{
    private readonly string wrapper;
    private readonly string hostLog;
    private Process process;

    private CacheScenarioService(string name, string wrapper, string hostLog)
    {
        ServiceName = name;
        CanStop = true;
        AutoLog = false;
        this.wrapper = wrapper;
        this.hostLog = hostLog;
    }

    public static int Main(string[] args)
    {
        if (args.Length != 3)
        {
            Console.Error.WriteLine("Usage: cache_scenario_service.exe SERVICE_NAME WRAPPER_CMD HOST_LOG");
            return 2;
        }
        ServiceBase.Run(new CacheScenarioService(args[0], args[1], args[2]));
        return 0;
    }

    // OnStart must return quickly, so it starts the wrapper and does not wait for it.
    protected override void OnStart(string[] args)
    {
        // The scenario finds its state file in Dir.tmpdir (TMPDIR, then TMP, then TEMP) and the cache in
        // the profile folder.
        Log("USERNAME=" + Environment.GetEnvironmentVariable("USERNAME") +
            " USERPROFILE=" + Environment.GetEnvironmentVariable("USERPROFILE") +
            " TMPDIR=" + Environment.GetEnvironmentVariable("TMPDIR") +
            " TMP=" + Environment.GetEnvironmentVariable("TMP") +
            " TEMP=" + Environment.GetEnvironmentVariable("TEMP"));
        try
        {
            ProcessStartInfo info = new ProcessStartInfo(
                Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /c \"" + wrapper + "\"");
            info.UseShellExecute = false;
            info.CreateNoWindow = true;
            info.WorkingDirectory = Path.GetDirectoryName(wrapper);
            process = Process.Start(info);
            Log("The wrapper runs as process " + process.Id + ".");
        }
        catch (Exception e)
        {
            Log("The wrapper did not start: " + e);
            throw;
        }
    }

    // A stop before the wrapper ends, for example after a timeout, also stops cmd.exe and Ruby.
    protected override void OnStop()
    {
        Process running = process;
        if (running == null || running.HasExited)
        {
            return;
        }
        Log("The service stops process " + running.Id + " and its child processes.");
        ProcessStartInfo info = new ProcessStartInfo(
            Path.Combine(Environment.SystemDirectory, "taskkill.exe"), "/PID " + running.Id + " /T /F");
        info.UseShellExecute = false;
        info.CreateNoWindow = true;
        using (Process kill = Process.Start(info))
        {
            kill.WaitForExit(10000);
        }
    }

    private void Log(string text)
    {
        try
        {
            File.AppendAllText(hostLog, DateTime.Now.ToString("o") + " " + text + Environment.NewLine);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
