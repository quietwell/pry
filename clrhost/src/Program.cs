using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost;

/// <summary>
/// Inspects the .NET runtimes of one process or dump for pry, over stdin and stdout (contract C1). It ends when
/// stdin does.
/// </summary>
internal static class Program
{
    private const int ProtocolError = 2;
    private const int CallStack = 16 << 20;       // the most a call may use: structures of the target are walked recursively
    private const int LeaveMs = 1000;             // pry waits 2 s before it ends the process

    /// <param name="needed">Files and folders that it will have to read; see <see cref="Confinement.Enter"/>.</param>
    private static int Main(string[] needed) => Run(new Confinement(), needed);

    /// <param name="more">Calls that only tests have.</param>
    internal static int Run(Confinement confinement, string[] needed, params IOp[] more)
    {
        // Only frames may reach stdout, so a library that prints goes to stderr instead.
        using Stream output = Console.OpenStandardOutput();
        Console.SetError(new StreamWriter(Console.OpenStandardError(), new UTF8Encoding(false)) { AutoFlush = true });
        Console.SetOut(Console.Error);
        Trace.Listeners.Clear();

        PrivateFolder folder = confinement.Enter(needed);
        // ClrMD copies debugging DLLs to the temporary folder: let that be ours, which gets cleaned up.
        Environment.SetEnvironmentVariable("TMP", folder.Path);
        Environment.SetEnvironmentVariable("TEMP", folder.Path);

        Frames.Write(output, FrameType.Hello, 0, Json.Write(new
        {
            protocol = 1,
            version = VersionOf(typeof(Program).Assembly),
            arch = Session.Architecture,
            clrmd = VersionOf(typeof(DataTarget).Assembly),
            not_in_force = confinement.Missing,
        }));

        using Stream input = Console.OpenStandardInput();
        var channel = new Channel(input, output);
        var worker = new Thread(() => Serve(channel, folder, confinement, more), StackWatch.Reserve) { IsBackground = true, Name = "calls" };
        worker.Start();
        try
        {
            channel.Listen();
        }
        catch (FrameException e)
        {
            Log.Write($"protocol error: {e.Message}");
            return ProtocolError;
        }
        worker.Join(LeaveMs);
        return 0;
    }

    private static void Serve(Channel channel, PrivateFolder folder, Confinement confinement, IOp[] more)
    {
        using PrivateFolder ours = folder;
        using var session = new Session(channel, folder, confinement.Close);
        var calls = new Calls(session, more);
        using var watch = new StackWatch("calls", CallStack);
        try
        {
            while (channel.NextCall() is Frame call)
                channel.Answer(call.Id, watch.During(() => calls.Answer(call.Payload, channel.Cancelled)));
        }
        catch (IOException e)
        {
            Log.Write($"pry is gone: {e.Message}");
        }
    }

    /// <summary>The package version, without the commit that builds append after a plus sign.</summary>
    private static string VersionOf(Assembly assembly)
    {
        string? text = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        return (text ?? assembly.GetName().Version?.ToString() ?? "").Split('+')[0];
    }
}
