using System;
using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost;

/// <summary>
/// Skeleton of the helper: it says HELLO (contract C1) and ends when stdin closes. It serves no calls yet.
/// </summary>
internal static class Program
{
    private const byte FrameHello = 7;

    private static int Main()
    {
        // Only frames may reach stdout, so a library that prints goes to stderr instead.
        using Stream output = Console.OpenStandardOutput();
        Console.SetOut(Console.Error);

        WriteFrame(output, FrameHello, 0, JsonSerializer.SerializeToUtf8Bytes(new
        {
            protocol = 1,
            version = VersionOf(typeof(Program).Assembly),
            arch = RuntimeInformation.ProcessArchitecture == Architecture.X86 ? "x86" : "x64",
            clrmd = VersionOf(typeof(DataTarget).Assembly),
        }));

        using Stream input = Console.OpenStandardInput();
        input.CopyTo(Stream.Null);
        return 0;
    }

    private static void WriteFrame(Stream output, byte type, uint id, ReadOnlySpan<byte> payload)
    {
        Span<byte> header = stackalloc byte[12];
        header.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)payload.Length);
        header[4] = type;
        BinaryPrimitives.WriteUInt32LittleEndian(header[8..], id);
        output.Write(header);
        output.Write(payload);
        output.Flush();
    }

    /// <summary>The package version, without the commit that builds append after a plus sign.</summary>
    private static string VersionOf(Assembly assembly)
    {
        string? text = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        return (text ?? assembly.GetName().Version?.ToString() ?? "").Split('+')[0];
    }
}
