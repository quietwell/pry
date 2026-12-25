using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost;

/// <summary>
/// Keeps ClrMD from taking a file of this PC for one of the target.
/// <para>
/// When the target refuses the metadata of a module, the debugging DLL asks for the file at the path that it
/// read from the target. ClrMD asks its locator first; if that has nothing, ClrMD opens the path itself, on
/// this PC. Types then get their names from a file that may be another one, and nothing tells of it. So a
/// request for a path is answered with an image of our own that has no metadata.
/// </para>
/// </summary>
internal sealed class NoHostFiles(string emptyImage, Action<string> onMissing) : IFileLocator
{
    public string? FindPEImage(string fileName, int buildTimeStamp, int imageSize, bool checkProperties) =>
        Answer(fileName);

    public string? FindPEImage(string fileName, SymbolProperties archivedUnder, ImmutableArray<byte> buildIdOrUUID,
                               OSPlatform originalPlatform, bool checkProperties) => Answer(fileName);

    private string? Answer(string fileName)
    {
        onMissing(fileName);
        // ClrMD does not open a bare name by itself, and would take our image for the module's own memory.
        return fileName.AsSpan().ContainsAny('\\', '/') ? emptyImage : null;
    }
}

/// <summary>
/// A folder for the files that only this process may touch: the copies of debugging DLLs, ours and ClrMD's,
/// and the empty image. A helper that was killed leaves its folder behind; the next one removes it.
/// </summary>
internal sealed class PrivateFolder : IDisposable
{
    private const string Prefix = "pry-clrhost-";

    private readonly FileStream _emptyImage;

    public PrivateFolder()
    {
        Sweep();
        Path = Directory.CreateTempSubdirectory($"{Prefix}{Environment.ProcessId}-").FullName;
        EmptyImage = System.IO.Path.Combine(Path, "empty.dll");
        File.WriteAllBytes(EmptyImage, MakeEmptyImage());
        // Kept open, so that nobody can change or remove it: without it ClrMD would open the real path.
        _emptyImage = new FileStream(EmptyImage, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!Equals(_emptyImage, MakeEmptyImage()))
            throw new IOException($"{EmptyImage} is not what was written");
    }

    public string Path { get; }

    /// <summary>A valid PE file without sections, directories and metadata.</summary>
    public string EmptyImage { get; }

    public void Dispose()
    {
        _emptyImage.Dispose();
        Remove(Path);
    }

    private static bool Equals(FileStream file, ReadOnlySpan<byte> expected)
    {
        byte[] actual = new byte[expected.Length];
        return file.Length == expected.Length
            && file.ReadAtLeast(actual, actual.Length, throwOnEndOfStream: false) == actual.Length
            && expected.SequenceEqual(actual);
    }

    private static byte[] MakeEmptyImage()
    {
        const int Header = 0x40, Optional = Header + 24;
        byte[] image = new byte[512];
        "MZ"u8.CopyTo(image);
        image[0x3C] = Header;
        "PE"u8.CopyTo(image.AsSpan(Header));
        BitConverter.TryWriteBytes(image.AsSpan(Header + 4), (ushort)0x8664);
        BitConverter.TryWriteBytes(image.AsSpan(Header + 20), (ushort)240);        // size of the optional header
        BitConverter.TryWriteBytes(image.AsSpan(Header + 22), (ushort)0x2022);     // an executable image, a DLL
        BitConverter.TryWriteBytes(image.AsSpan(Optional), (ushort)0x20B);
        BitConverter.TryWriteBytes(image.AsSpan(Optional + 32), 0x1000);           // section alignment
        BitConverter.TryWriteBytes(image.AsSpan(Optional + 36), 512);              // file alignment
        BitConverter.TryWriteBytes(image.AsSpan(Optional + 56), 0x1000);           // size of the image
        BitConverter.TryWriteBytes(image.AsSpan(Optional + 60), 512);              // size of the headers
        BitConverter.TryWriteBytes(image.AsSpan(Optional + 108), 16);              // directories, all empty
        return image;
    }

    private static void Sweep()
    {
        try
        {
            foreach (string folder in Directory.EnumerateDirectories(System.IO.Path.GetTempPath(), Prefix + "*").Take(100))
            {
                string owner = System.IO.Path.GetFileName(folder)[Prefix.Length..].Split('-')[0];
                if (int.TryParse(owner, out int processId) && !IsRunning(processId))
                    Remove(folder);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Write($"cannot look for old folders: {e.Message}");
        }
    }

    private static bool IsRunning(int processId)
    {
        try
        {
            using Process process = Process.GetProcessById(processId);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static void Remove(string folder)
    {
        try
        {
            Directory.Delete(folder, recursive: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Write($"cannot remove {folder}: {e.Message}");
        }
    }
}
