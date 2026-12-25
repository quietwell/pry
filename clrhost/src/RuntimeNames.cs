using System;

namespace Pry.ClrHost;

/// <summary>What a .NET runtime is called in a list of modules.</summary>
internal static class RuntimeNames
{
    /// <summary>.NET Framework 4 and .NET (Core).</summary>
    public static bool IsRuntime(string name) => IsOneOf(name, "clr.dll", "coreclr.dll");

    /// <summary>.NET Framework 1 to 3.5, which nothing here can inspect.</summary>
    public static bool IsOldRuntime(string name) => IsOneOf(name, "mscorwks.dll", "mscorsvr.dll");

    /// <summary>A program can have the runtime inside itself: single-file and NativeAOT.</summary>
    public static bool IsProgram(string name) => name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);

    public static bool MayHoldRuntime(string name) => IsRuntime(name) || IsOldRuntime(name) || IsProgram(name);

    /// <summary>
    /// The last part of a path, without anything that could make a path of it again: ClrMD opens a module's
    /// file on this PC when its memory cannot be read and its name says where that file is.
    /// </summary>
    public static string Leaf(string path) => path[(path.AsSpan().LastIndexOfAny('\\', '/', ':') + 1)..];

    private static bool IsOneOf(string name, string first, string second) =>
        name.Equals(first, StringComparison.OrdinalIgnoreCase) || name.Equals(second, StringComparison.OrdinalIgnoreCase);
}
