using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Diagnostics.Runtime.DataReaders.Implementation;

namespace Pry.ClrHost;

/// <summary>
/// The target as the debugging DLL of one runtime sees it: no other module has the name of this runtime.
/// <para>
/// The debugging DLL of .NET Framework knows its runtime by name only. It asks where "clr.dll" is, and ClrMD gives the first
/// module that is called so: any DLL of that name at a lower address, "clr.exe" as well. Then it reads the variables
/// of the runtime out of the wrong module.
/// </para>
/// </summary>
internal sealed class RuntimeView(TargetReader reader, ulong runtime, string name) : IDataReader, IThreadReader
{
    /// <summary>The same runtime, seen so; itself when no other module has its name.</summary>
    /// <exception cref="InvalidDataException">Reading has ended meanwhile, so it was not found again.</exception>
    public static ClrInfo Of(ClrInfo info, TargetReader reader, DataTargetOptions options)
    {
        var view = new RuntimeView(reader, info.ModuleInfo.ImageBase, info.ModuleInfo.FileName);
        if (!reader.EnumerateModules().Any(view.IsOther))
            return info;
        long failures = reader.Failures;
        if (new DataTarget(view, options).ClrVersions.FirstOrDefault(i => i.ModuleInfo.ImageBase == info.ModuleInfo.ImageBase) is ClrInfo same)
            return same;
        reader.MissUnlessExplained(failures);
        throw new InvalidDataException("the runtime is not where it was a moment before");       // the other one would be taken for it
    }

    public IEnumerable<ModuleInfo> EnumerateModules() => reader.EnumerateModules().Where(m => !IsOther(m));

    /// <summary>ClrMD compares names without what is behind their last dot.</summary>
    private bool IsOther(ModuleInfo module) => module.ImageBase != runtime
        && Path.GetFileNameWithoutExtension(module.FileName).Equals(Path.GetFileNameWithoutExtension(name), StringComparison.CurrentCultureIgnoreCase);

    // ---------------------------------------------- all else as it is ----

    public string DisplayName => reader.DisplayName;

    public bool IsThreadSafe => reader.IsThreadSafe;

    public OSPlatform TargetPlatform => reader.TargetPlatform;

    public Architecture Architecture => reader.Architecture;

    public int ProcessId => reader.ProcessId;

    public int PointerSize => reader.PointerSize;

    public int Read(ulong address, Span<byte> buffer) => reader.Read(address, buffer);

    public bool Read<T>(ulong address, out T value) where T : unmanaged => reader.Read(address, out value);

    public T Read<T>(ulong address) where T : unmanaged => reader.Read<T>(address);

    public bool ReadPointer(ulong address, out ulong value) => reader.ReadPointer(address, out value);

    public ulong ReadPointer(ulong address) => reader.ReadPointer(address);

    public bool GetThreadContext(uint threadID, uint contextFlags, Span<byte> context) => reader.GetThreadContext(threadID, contextFlags, context);

    public IEnumerable<uint> EnumerateOSThreadIds() => reader.EnumerateOSThreadIds();

    public ulong GetThreadTeb(uint osThreadId) => reader.GetThreadTeb(osThreadId);

    public void FlushCachedData() => reader.FlushCachedData();
}
