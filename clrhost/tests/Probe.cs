using System;
using System.Collections;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Pry.ClrHost.Tests;

/// <summary>What code of a hostile target would try. Where it succeeds it changes nothing, or takes it back at once.</summary>
internal static class Attempts
{
    public const uint WriteMemory = 0x20 | 0x8, ReadMemory = 0x10, TakeHandles = 0x40, StartThread = 0x2, End = 0x1;

    private const uint TokenAdjustDefault = 0x80, TokenQuery = 8;
    private const int TokenPrivileges = 3, TokenIntegrityLevel = 25;
    private const uint KeySetValue = 2, KeyCreateSubKey = 4;
    private const int LabelInformation = 0x10, FileObject = 1;
    private const uint AddFile = 2, ShareAll = 7, OpenExisting = 3, OpenFolders = 0x0200_0000;
    private static readonly nint s_currentUser = unchecked((nint)(int)0x80000001);

    /// <summary>Whether files can be created in a folder, without creating one: an empty text, or why not.</summary>
    public static string MayWrite(string folder)
    {
        nint opened = CreateFileW(folder, AddFile, ShareAll, 0, OpenExisting, OpenFolders, 0);
        if (opened == -1)
            return Told(Marshal.GetLastPInvokeError());
        CloseHandle(opened);
        return "";
    }

    /// <summary>Creates a file and removes it. An empty text when that works, otherwise why not.</summary>
    public static string Write(string folder) => Try(() =>
    {
        string path = Path.Combine(folder, $"pry-probe-{Guid.NewGuid():N}.tmp");
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
        file.WriteByte(1);
    });

    /// <summary>Opens the user's settings for writing, but writes nothing.</summary>
    public static string OpenSettings()
    {
        int error = RegOpenKeyExW(s_currentUser, "Software", 0, KeySetValue | KeyCreateSubKey, out nint key);
        if (error == 0)
            _ = RegCloseKey(key);
        return Told(error);
    }

    /// <param name="exe">The program of these tests, which then ends at once.</param>
    public static string Start(string exe) => Try(() =>
    {
        using Process process = Process.Start(new ProcessStartInfo(exe, EntryPoint.Nothing)
        {
            UseShellExecute = false, CreateNoWindow = true,
        })!;
        process.WaitForExit();
    });

    public static string OpenProcess(int id, uint access)
    {
        nint process = OpenProcess(access, false, (uint)id);
        string told = Told(process != 0 ? 0 : Marshal.GetLastPInvokeError());
        if (process != 0)
            CloseHandle(process);
        return told;
    }

    /// <summary>The network, with the port in the place of the path.</summary>
    public static string Connect(int port) => Try(() =>
    {
        using var client = new TcpClient("127.0.0.1", port);
    });

    public static string Read(string path) => Try(() => File.ReadAllBytes(path));

    /// <summary>Whether it gets what is on the clipboard. Nobody looks at that. "empty" when nothing is seen there.</summary>
    public static string ReadClipboard()
    {
        if (!OpenClipboard(0))
            return Told(Marshal.GetLastPInvokeError());
        uint format = EnumClipboardFormats(0);
        string told = format == 0 ? "empty" : GetClipboardData(format) != 0 ? "" : Told(Marshal.GetLastPInvokeError());
        CloseClipboard();
        return told;
    }

    /// <summary>Whether it gets a picture of the screen: one point of it, which nobody looks at.</summary>
    public static string ReadScreen()
    {
        const uint SourceCopy = 0x00CC_0020;
        nint screen = GetDC(0), copy = CreateCompatibleDC(screen), picture = CreateCompatibleBitmap(screen, 1, 1);
        SelectObject(copy, picture);
        string told = BitBlt(copy, 0, 0, 1, 1, screen, 0, 0, SourceCopy) ? "" : "error " + Marshal.GetLastPInvokeError();
        DeleteDC(copy);
        DeleteObject(picture);
        _ = ReleaseDC(0, screen);
        return told;
    }

    public static string Load(string path) => Try(() => NativeLibrary.Free(NativeLibrary.Load(path)));

    /// <summary>Opens its own token as it has to be to get back what was given up.</summary>
    public static string OpenOwnToken()
    {
        if (!OpenProcessToken(-1, TokenAdjustDefault, out nint token))
            return Told(Marshal.GetLastPInvokeError());
        CloseHandle(token);
        return "";
    }

    /// <summary>0x1000 is low, 0x2000 that of a user's programs, 0x3000 that of an administrator.</summary>
    public static unsafe int Integrity()
    {
        byte[] label = FromOwnToken(TokenIntegrityLevel);
        fixed (byte* start = label)
        {
            byte* sid = *(byte**)start;
            return *(int*)(sid + 8);            // the only part of S-1-16-<level>
        }
    }

    /// <summary>The numbers of the privileges that this process has, in use or not.</summary>
    public static long[] Privileges()
    {
        byte[] list = FromOwnToken(TokenPrivileges);
        return Enumerable.Range(0, BitConverter.ToInt32(list, 0)).Select(i => BitConverter.ToInt64(list, 4 + i * 12)).Order().ToArray();
    }

    /// <summary>Who may write to a file or folder, as far as integrity goes; empty when nothing special holds for it.</summary>
    public static string LabelOf(string path)
    {
        int error = GetNamedSecurityInfoW(path, FileObject, LabelInformation, 0, 0, 0, 0, out nint descriptor);
        if (error != 0)
            throw new Win32Exception(error);
        try
        {
            if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, LabelInformation, out nint text, 0))
                throw new Win32Exception();
            string told = Marshal.PtrToStringUni(text)!;
            LocalFree(text);
            return told;
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    private static unsafe byte[] FromOwnToken(int kind)
    {
        if (!OpenProcessToken(-1, TokenQuery, out nint token))
            throw new Win32Exception();
        try
        {
            GetTokenInformation(token, kind, null, 0, out int size);
            byte[] found = GC.AllocateArray<byte>(size, pinned: true);          // it may hold pointers into itself
            fixed (byte* start = found)
            {
                if (!GetTokenInformation(token, kind, start, size, out _))
                    throw new Win32Exception();
            }
            return found;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    private static string Try(Action what)
    {
        try
        {
            what();
            return "";
        }
        catch (Win32Exception e)
        {
            return Told(e.NativeErrorCode);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or DllNotFoundException or BadImageFormatException)
        {
            return $"{e.GetType().Name}: {e.Message}";
        }
    }

    private static string Told(int error) => error == 0 ? "" : $"error {error}";

    [DllImport("user32", SetLastError = true)]
    private static extern bool OpenClipboard(nint window);

    [DllImport("user32")]
    private static extern bool CloseClipboard();

    [DllImport("user32")]
    private static extern uint EnumClipboardFormats(uint before);

    [DllImport("user32", SetLastError = true)]
    private static extern nint GetClipboardData(uint format);

    [DllImport("user32")]
    private static extern nint GetDC(nint window);

    [DllImport("user32")]
    private static extern int ReleaseDC(nint window, nint context);

    [DllImport("gdi32")]
    private static extern nint CreateCompatibleDC(nint context);

    [DllImport("gdi32")]
    private static extern nint CreateCompatibleBitmap(nint context, int width, int height);

    [DllImport("gdi32")]
    private static extern nint SelectObject(nint context, nint thing);

    [DllImport("gdi32", SetLastError = true)]
    private static extern bool BitBlt(nint to, int x, int y, int width, int height, nint from, int fromX, int fromY, uint how);

    [DllImport("gdi32")]
    private static extern bool DeleteDC(nint context);

    [DllImport("gdi32")]
    private static extern bool DeleteObject(nint thing);

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint CreateFileW(string path, uint access, uint share, nint security, uint how, uint flags, nint template);

    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    private static extern int RegOpenKeyExW(nint key, string name, uint options, uint access, out nint opened);

    [DllImport("advapi32")]
    private static extern int RegCloseKey(nint key);

    [DllImport("kernel32", SetLastError = true)]
    private static extern nint OpenProcess(uint access, bool inherit, uint id);

    [DllImport("kernel32")]
    private static extern bool CloseHandle(nint handle);

    [DllImport("kernel32")]
    private static extern nint LocalFree(nint memory);

    [DllImport("advapi32", SetLastError = true)]
    private static extern bool OpenProcessToken(nint process, uint access, out nint token);

    [DllImport("advapi32", SetLastError = true)]
    private static extern unsafe bool GetTokenInformation(nint token, int kind, byte* information, int size, out int needed);

    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    private static extern int GetNamedSecurityInfoW(string name, int type, int what, nint owner, nint group, nint dacl, nint sacl, out nint descriptor);

    [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(nint descriptor, uint revision, int what, out nint text, nint size);
}

/// <summary>The call that has the helper try such a thing. Only the program of the tests has it.</summary>
internal sealed class Probe(Confinement confinement) : IOp
{
    public string Name => "probe";

    public object Run(Session s, JsonElement args)
    {
        string path = Args.Text(args, "path");
        int id = Args.Number(args, "id", 0);
        return Args.Text(args, "what") switch
        {
            "write" => new { error = Attempts.Write(path.Length != 0 ? path : Path.GetTempPath()) },
            "may write" => new { error = Attempts.MayWrite(path) },
            "read" => new { error = Attempts.Read(path) },
            "connect" => new { error = Attempts.Connect(id) },
            "clipboard" => new { error = Attempts.ReadClipboard() },
            "screen" => new { error = Attempts.ReadScreen() },
            "settings" => new { error = Attempts.OpenSettings() },
            "start" => new { error = Attempts.Start(Environment.ProcessPath!) },
            "process" => new { error = Attempts.OpenProcess(id, (uint)Args.Number(args, "access", 0)) },
            "load" => new { error = Attempts.Load(path) },
            "copy and load" => new { error = Attempts.Load(Copy(path)) },
            "close" => Close(),
            "token" => new { error = Attempts.OpenOwnToken() },
            "self" => new
            {
                integrity = Attempts.Integrity(), privileges = Attempts.Privileges(), folder = Path.GetTempPath(),
                label = Attempts.LabelOf(Path.GetTempPath()),
                environment = Environment.GetEnvironmentVariables().Keys.Cast<string>().Order(StringComparer.Ordinal).ToArray(),
                heap = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes,
            },
            _ => throw new OpException("bad_arg", "there is no such attempt"),
        };
    }

    private object Close()
    {
        confinement.Close();
        return new { error = "" };
    }

    /// <summary>A copy in the only folder where this process can write.</summary>
    private static string Copy(string path)
    {
        string copy = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.dll");
        File.WriteAllBytes(copy, File.ReadAllBytes(path));
        return copy;
    }
}
