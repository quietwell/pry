using System;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Diagnostics.Runtime.Utilities;

namespace Pry.ClrHost.Ops;

/// <summary>How far the static constructor of a type has got.</summary>
internal enum StaticsState
{
    /// <summary>It has ended, or there is none.</summary>
    Ready,

    /// <summary>It threw. The program gets a TypeInitializationException whenever it uses the type.</summary>
    Threw,

    /// <summary>It has not begun, or it has begun and not ended. The runtime does not tell which.</summary>
    NotEnded,
}

/// <summary>
/// Where a type has its static fields: numbers and pointers in one place, references in another. 0 when the
/// runtime has made no room. The offset of a field counts from there.
/// </summary>
internal readonly record struct StaticsPlace(ulong Numbers, ulong Objects, StaticsState State)
{
    public bool HasRoom => Numbers != 0 || Objects != 0;
}

/// <summary>
/// The questions about static fields that ClrMD asks, too, but whose answers it hands out changed: it says nothing
/// about a type whose static constructor has not ended well, and it takes System.Enum for a number and a function
/// pointer for an object, and so looks in the wrong place. See <see cref="JitDac"/> for how the interface is reached.
/// </summary>
internal sealed unsafe class ObjectsDac : IDisposable
{
    private const int ModuleDataSlot = 10, LocalModuleOfDomainSlot = 53, LocalModuleSlot = 54, LocalModuleOfThreadSlot = 55;
    private const int BasesSlot = 0, BasesOfThreadSlot = 1, StateSlot = 2;     // of ISOSDacInterface14
    private const int UnknownSlots = 3;             // those of IUnknown come first
    private const byte IsReady = 1, HasFailed = 2;
    private const ulong LowestAddress = 0x10000;    // Windows gives no memory below

    private static readonly Guid s_sos = new("436f00f2-b42a-4b9f-870c-e73db66ae930");
    private static readonly Guid s_sos14 = new("9aa22aca-6dc6-4a0c-b4e0-70d2416b9837");

    private readonly TargetReader _reader;
    private readonly nint _sos;
    private readonly nint _sos14;                   // from .NET 9 on

    public ObjectsDac(ClrRuntime runtime, TargetReader reader)
    {
        _reader = reader;
        object services = Field(runtime, typeof(ClrRuntime), "_services");
        var sos = (CallableCOMWrapper)Field(services, services.GetType(), "_sos");
        _sos = sos.QueryInterface(s_sos);
        _sos14 = sos.QueryInterface(s_sos14);
        if (_sos == 0)
            throw new NotSupportedException("the debugging DLL has no ISOSDacInterface");
    }

    /// <summary>Whether the runtime knows the places by type, also those of generic types and of ones made at run time.</summary>
    public bool KnowsAll => _sos14 != 0;

    /// <summary>The static fields of a type in a domain. Null when that could not be found out.</summary>
    /// <remarks>Not for the generic types of .NET Framework: see <see cref="ObjectsFrameworkStatics"/>.</remarks>
    public StaticsPlace? OfType(ClrType type, ClrAppDomain domain)
    {
        if (_sos14 != 0)
        {
            ulong numbers = 0, objects = 0;
            return StateOf(type) is StaticsState state && ((delegate* unmanaged[Stdcall]<nint, ulong, ulong*, ulong*, int>)Slot(_sos14, BasesSlot))(
                _sos14, Out(type.MethodTable), &numbers, &objects) >= 0 ? new StaticsPlace(In(numbers), In(objects), state) : null;
        }
        if (OfModule(type.Module, type.IsShared, domain) is not LocalModule module)
            return null;
        if (module.Classes == 0)
            return new StaticsPlace(0, 0, StaticsState.NotEnded);
        return _reader.Read(In(module.Classes) + ((uint)type.MetadataToken & 0xFF_FFFF) - 1, out byte flags)
            ? new StaticsPlace(In(module.Numbers), In(module.Objects), StateOf(flags)) : null;
    }

    /// <summary>The same for the fields that each thread has for itself.</summary>
    public StaticsPlace? OfThread(ClrType type, ClrThread thread, StaticsState state)
    {
        ulong numbers = 0, objects = 0;
        if (_sos14 != 0)
        {
            return ((delegate* unmanaged[Stdcall]<nint, ulong, ulong, ulong*, ulong*, int>)Slot(_sos14, BasesOfThreadSlot))(
                _sos14, Out(type.MethodTable), Out(thread.Address), &numbers, &objects) >= 0 ? new StaticsPlace(In(numbers), In(objects), state) : null;
        }
        if (OfModule(type.Module) is not ModuleData data)
            return null;
        LocalModule local = default;
        return ((delegate* unmanaged[Stdcall]<nint, ulong, uint, LocalModule*, int>)Slot(_sos, LocalModuleOfThreadSlot))(
            _sos, Out(thread.Address), (uint)data.Index, &local) >= 0
            ? new StaticsPlace(In(local.Numbers), In(local.Objects), state) : new StaticsPlace(0, 0, state);
    }

    /// <summary>
    /// Where a domain of .NET Framework keeps the static fields of a module; 0 when it has not loaded it. Whether the
    /// module itself belongs to all domains is not known, only whether the type does.
    /// </summary>
    public ulong? HomeOf(ClrModule module, bool isShared, ClrAppDomain domain)
    {
        LocalModule? first = OfModule(module, isShared, domain);
        LocalModule? found = first is { Numbers: not 0 } ? first : OfModule(module, !isShared, domain) is { Numbers: not 0 } other ? other : first;
        return found is LocalModule local ? In(local.Numbers) : null;
    }

    /// <summary>The flags that .NET had for a type until version 8.</summary>
    public static StaticsState StateOf(uint flags) =>
        (flags & HasFailed) != 0 ? StaticsState.Threw : (flags & IsReady) != 0 ? StaticsState.Ready : StaticsState.NotEnded;

    public void Dispose()
    {
        Marshal.Release(_sos);
        if (_sos14 != 0)
            Marshal.Release(_sos14);
    }

    private StaticsState? StateOf(ClrType type)
    {
        uint flags = 0;
        return ((delegate* unmanaged[Stdcall]<nint, ulong, uint*, int>)Slot(_sos14, StateSlot))(_sos14, Out(type.MethodTable), &flags) >= 0
            ? StateOf(flags) : null;
    }

    private LocalModule? OfModule(ClrModule module, bool isShared, ClrAppDomain domain)
    {
        LocalModule local = default;
        if (!isShared)
        {
            if (module.AppDomain.Address != domain.Address)
                return local;
            return ((delegate* unmanaged[Stdcall]<nint, ulong, LocalModule*, int>)Slot(_sos, LocalModuleSlot))(_sos, Out(module.Address), &local) >= 0 ? local : null;
        }
        // One module for all domains, each of which has its own values. The answer for one that has not loaded it is an error.
        if (OfModule(module) is not ModuleData data)
            return null;
        long failures = _reader.Failures;
        LocalModule ofDomain = default;
        _reader.Trial(() =>
        {
            LocalModule found = default;
            if (((delegate* unmanaged[Stdcall]<nint, ulong, int, LocalModule*, int>)Slot(_sos, LocalModuleOfDomainSlot))(
                _sos, Out(domain.Address), (int)data.Id, &found) >= 0)
                ofDomain = found;
            // The DLL finds that out by following a null pointer, and there is never any memory: that is no gap.
            return _reader.Failures == failures || _reader.LastShort >= LowestAddress;
        });
        return ofDomain;
    }

    private ModuleData? OfModule(ClrModule module)
    {
        ModuleData data = default;
        return ((delegate* unmanaged[Stdcall]<nint, ulong, ModuleData*, int>)Slot(_sos, ModuleDataSlot))(_sos, Out(module.Address), &data) >= 0 ? data : null;
    }

    private static object Field(object of, Type type, string name) =>
        type.GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(of)
        ?? throw new NotSupportedException($"this ClrMD has no {type.Name}.{name}");

    private static void* Slot(nint instance, int index) => (*(void***)instance)[UnknownSlots + index];

    /// <summary>The debugging DLL takes and gives 32-bit addresses with their sign extended.</summary>
    private ulong Out(ulong address) => _reader.PointerSize == 4 ? (ulong)(int)address : address;

    private ulong In(ulong address) => _reader.PointerSize == 4 ? (uint)address : address;

    // The structures of dacprivate.h. Their names there are Dacp...Data.
    private struct LocalModule
    {
        public ulong Owner, Id, Classes, DynamicClasses, Objects, Numbers;
    }

    private struct ModuleData
    {
        public ulong Address, File, ILBase, Metadata, MetadataSize, Assembly;
        public uint IsReflection, IsFile;
        public ulong BaseClassIndex, Id;
        public uint TransientFlags;
        public ulong Types, TypeReferences, Methods, Fields, MemberReferences, Files, Modules, LoaderAllocator, ThunkHeap, Index;
    }
}
