using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Pry.ClrHost;

/// <summary>
/// Takes from this process what it does not need, before it sees the first byte of a target. Damaged data can make
/// Microsoft's debugging DLL call through memory that it has freed, so code of a hostile target may come to run here.
/// It then finds a process that can change nothing of the user's, starts no program and reaches no other one.
/// <para>
/// Nothing of this can be taken back. What Windows or a policy does not allow is left out and told to pry: the helper
/// works without it as well.
/// </para>
/// </summary>
internal class Confinement
{
    private const string Integrity = "low_integrity", FileRights = "file_rights", Privileges = "no_privileges",
        Children = "no_child_processes", RemoteImages = "no_remote_images", Extensions = "no_extension_points",
        Handles = "handle_checks";

    private uint _images;

    /// <summary>The names of what is not in force, for pry.</summary>
    public IReadOnlyCollection<string> Missing => _missing;

    private readonly List<string> _missing = [];

    /// <summary>Goes in, and gives the only folder in which this process can write from now on.</summary>
    /// <param name="needed">
    /// What pry will have it read. From low integrity Windows gives no access to files on another PC, not even to read
    /// them, so a helper that needs one stays as it is.
    /// </param>
    public PrivateFolder Enter(IEnumerable<string> needed)
    {
        if (!DropPrivileges())                  // before the next step, which closes our own token to us
            Lacks(Privileges);
        PrivateFolder folder = (needed.Append(Environment.ProcessPath!).Any(IsRemote) ? null : PrivateFolder.MakeLow()) ?? new PrivateFolder();
        // With what others of low integrity could write, a process that is above them must not work.
        if (!folder.IsLow || folder.IsRemote || !LowerIntegrity())
        {
            Lacks(Integrity);
            if (folder.IsLow)
            {
                folder.Dispose();
                folder = new PrivateFolder();
            }
        }
        else if (!FilesHaveRights())
        {
            Lacks(FileRights);                  // like exFAT: everybody may change every file on that drive, pry's as well
        }
        if (!Set(Policy.ChildProcess, 1))
            Lacks(Children);
        if (!Set(Policy.ExtensionPoints, 1))
            Lacks(Extensions);
        if (!Set(Policy.HandleChecks, 1 | 2))                   // raise an exception, and for good
            Lacks(Handles);
        _images = folder.IsRemote || IsRemote(Environment.ProcessPath!) ? 0 : ImagesNotRemote;
        if (!Set(Policy.Images, _images | ImagesOfWindowsFirst) || _images == 0)
            Lacks(RemoteImages);
        return folder;
    }

    /// <summary>
    /// From now on no DLL loads that a program of low integrity could have written, like one in our own folder. The
    /// debugging DLL lies there, so this has to wait until it is loaded.
    /// </summary>
    public void Close()
    {
        if (!Set(Policy.Images, _images | ImagesOfWindowsFirst | ImagesNotLow))
            Log.Write("DLLs of low integrity can still be loaded");
    }

    private void Lacks(string what)
    {
        _missing.Add(what);
        Log.Write($"{what} is not in force: error {Marshal.GetLastPInvokeError()}");
    }

    /// <summary>Whether a file or folder is on another PC, whatever leads there. One that is not there is nowhere.</summary>
    internal static bool IsRemote(string path)
    {
        using SafeFileHandle? file = Open(path);
        Span<int> protocol = stackalloc int[RemoteProtocolSize / sizeof(int)];
        return file is not null && GetFileInformationByHandleEx(file, FileRemoteProtocolInfo, ref protocol[0], RemoteProtocolSize);
    }

    /// <summary>Whether the drive of a file keeps who may change it. FAT and exFAT do not.</summary>
    internal static bool HasRights(string path)
    {
        using SafeFileHandle? file = Open(path);
        return file is not null && GetVolumeInformationByHandleW(file, 0, 0, 0, 0, out uint flags, 0, 0)
            && (flags & PersistentRights) != 0;
    }

    private static SafeFileHandle? Open(string path)
    {
        SafeFileHandle file = CreateFileW(path, ReadAttributes, FileShare.ReadWrite | FileShare.Delete, 0, FileMode.Open, FoldersToo, 0);
        if (!file.IsInvalid)
            return file;
        file.Dispose();
        return null;
    }

    // ------------------------------------------------------------- the steps ----

    internal enum Policy
    {
        HandleChecks = 3, ExtensionPoints = 6, Images = 10, ChildProcess = 13,
    }

    private const uint ImagesNotRemote = 1, ImagesNotLow = 2, ImagesOfWindowsFirst = 4;

    protected virtual bool Set(Policy policy, uint flags) => SetProcessMitigationPolicy(policy, ref flags, sizeof(uint));

    /// <summary>Low integrity: Windows lets this process change nothing that is not marked as low itself.</summary>
    protected virtual unsafe bool LowerIntegrity()
    {
        if (!OpenProcessToken(-1, TokenAdjustDefault, out nint token))
            return false;
        try
        {
            // S-1-16-4096
            byte* sid = stackalloc byte[] { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0, 0 };
            var label = new SidAndAttributes { Sid = (nint)sid, Attributes = GroupIntegrity };
            return SetTokenInformation(token, TokenIntegrityLevel, ref label, Marshal.SizeOf<SidAndAttributes>() + 12);
        }
        finally
        {
            CloseHandle(token);
        }
    }

    /// <summary>Whether low integrity protects the files of pry.</summary>
    protected virtual bool FilesHaveRights() => HasRights(Environment.ProcessPath!);

    /// <summary>
    /// All but the one to reach a file below a folder that is closed to the user, which every program has. For an
    /// administrator there are some that go past every other rule.
    /// </summary>
    protected virtual unsafe bool DropPrivileges()
    {
        if (!OpenProcessToken(-1, TokenAdjustPrivileges | TokenQuery, out nint token))
            return false;
        try
        {
            GetTokenInformation(token, TokenPrivileges, null, 0, out int size);
            byte[] privileges = new byte[size];
            fixed (byte* list = privileges)
            {
                if (size < 4 || !GetTokenInformation(token, TokenPrivileges, list, size, out _))
                    return false;
                // a count, then for each a number of 8 bytes and its attributes
                for (int i = 0, count = *(int*)list; i < count; i++)
                {
                    uint* row = (uint*)(list + 4 + i * 12);
                    if (row[0] != ChangeNotify || row[1] != 0)
                        row[2] = PrivilegeRemoved;
                }
                return AdjustTokenPrivileges(token, false, list, size, 0, 0) && Marshal.GetLastPInvokeError() == 0;
            }
        }
        finally
        {
            CloseHandle(token);
        }
    }

    private const uint TokenQuery = 8, TokenAdjustPrivileges = 0x20, TokenAdjustDefault = 0x80;
    private const int TokenPrivileges = 3, TokenIntegrityLevel = 25;
    private const uint GroupIntegrity = 0x20, PrivilegeRemoved = 4, ChangeNotify = 23;
    private const int FileRemoteProtocolInfo = 13, RemoteProtocolSize = 116;
    private const uint PersistentRights = 8, ReadAttributes = 0x80, FoldersToo = 0x0200_0000;

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public nint Sid;
        public uint Attributes;
    }

    [DllImport("kernel32", SetLastError = true)]
    private static extern bool SetProcessMitigationPolicy(Policy policy, ref uint flags, nuint size);

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, nint security, FileMode mode, uint flags, nint template);

    [DllImport("kernel32", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind, ref int information, int size);

    [DllImport("kernel32", SetLastError = true)]
    private static extern bool GetVolumeInformationByHandleW(SafeFileHandle file, nint name, uint nameSize, nint serial,
        nint longestName, out uint flags, nint fileSystem, uint fileSystemSize);

    [DllImport("kernel32")]
    private static extern bool CloseHandle(nint handle);

    [DllImport("advapi32", SetLastError = true)]
    private static extern bool OpenProcessToken(nint process, uint access, out nint token);

    [DllImport("advapi32", SetLastError = true)]
    private static extern bool SetTokenInformation(nint token, int kind, ref SidAndAttributes information, int size);

    [DllImport("advapi32", SetLastError = true)]
    private static extern unsafe bool GetTokenInformation(nint token, int kind, byte* information, int size, out int needed);

    [DllImport("advapi32", SetLastError = true)]
    private static extern unsafe bool AdjustTokenPrivileges(nint token, bool disableAll, byte* privileges, int size, nint before, nint needed);
}
