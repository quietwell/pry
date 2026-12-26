using System;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Diagnostics.Runtime.Utilities;

namespace Pry.ClrHost.Ops;

/// <summary>
/// The questions about machine code that ClrMD knows how to ask, but does not hand out. ClrMD tells the newest
/// code of a method only, and not how it was made; the debugging DLL knows every piece of code that there is.
/// <para>
/// Two private fields of ClrMD lead to the interface, which is why its version is pinned; a test notices when
/// they are gone. The interface itself, ISOSDacInterface, is the one of Microsoft's SOS and never changes.
/// </para>
/// </summary>
internal sealed unsafe class JitDac : IDisposable
{
    private const int DomainDataSlot = 3, MethodDescDataSlot = 17, MethodDescFromIPSlot = 18, CodeHeaderDataSlot = 23, JitManagerListSlot = 24;
    private const int TieredVersionsSlot = 0;       // of ISOSDacInterface5
    private const int UnknownSlots = 3;             // those of IUnknown come first

    private static readonly Guid s_sos = new("436f00f2-b42a-4b9f-870c-e73db66ae930");
    private static readonly Guid s_sos5 = new("127d6abe-6c86-4e48-8e7b-220781c58101");

    private readonly bool _is32Bit;
    private readonly nint _sos;
    private readonly nint _sos5;                    // 0 for .NET Framework, which compiles a method once

    public JitDac(ClrRuntime runtime)
    {
        _is32Bit = runtime.DataTarget.DataReader.PointerSize == 4;
        object services = Field(runtime, typeof(ClrRuntime), "_services");
        var sos = (CallableCOMWrapper)Field(services, services.GetType(), "_sos");
        _sos = sos.QueryInterface(s_sos);
        _sos5 = sos.QueryInterface(s_sos5);
        if (_sos == 0)
            throw new NotSupportedException("the debugging DLL has no ISOSDacInterface");
    }

    /// <summary>
    /// The piece of code that an address belongs to; one behind the end of a method, up to the next one, counts as
    /// part of it. False when there is none, and when it could not be found out, which the reader knows.
    /// </summary>
    /// <param name="isOnlyCode">Whether there can be nothing but methods around the address.</param>
    public bool TryGetCode(ulong address, out JitCode code, bool isOnlyCode = false)
    {
        code = default;
        int result;
        if (!isOnlyCode)
        {
            // The question for the code itself takes what is not code for a stub, and follows whatever it finds
            // there: that ends in refused reads, which look like holes. This one says plainly that there is nothing.
            ulong method = 0;
            result = ((delegate* unmanaged[Stdcall]<nint, ulong, ulong*, int>)Slot(_sos, MethodDescFromIPSlot))(_sos, Out(address), &method);
            if (result == Nothing)
                return false;
        }
        CodeHeaderData data = default;
        result = ((delegate* unmanaged[Stdcall]<nint, ulong, CodeHeaderData*, int>)Slot(_sos, CodeHeaderDataSlot))(_sos, Out(address), &data);
        code = new JitCode(In(data.MethodDesc), In(data.MethodStart), data.HotSize, In(data.ColdStart), data.ColdSize, data.Kind == Precompiled);
        return result >= 0 && code.Start != 0 && code.MethodDesc != 0;
    }

    public bool TryGetMethod(ulong methodDesc, out JitMethodData method)
    {
        MethodDescData data = default;
        int needed = 0;
        int result = ((delegate* unmanaged[Stdcall]<nint, ulong, ulong, MethodDescData*, int, void*, int*, int>)Slot(_sos, MethodDescDataSlot))(
            _sos, Out(methodDesc), 0, &data, 0, null, &needed);
        method = new JitMethodData(In(data.Module), In(data.MethodTable), data.Token, data.IsDynamic != 0, data.HasNativeCode != 0 ? In(data.NativeCode) : 0);
        return result >= 0;
    }

    /// <summary>
    /// How each version of a method's code was made; the numbers are those of DacpTieredVersionData. False when
    /// the runtime does not tell, as .NET Framework, or when there are more than fit.
    /// </summary>
    public bool TryGetTiers(ulong methodDesc, Span<JitTier> versions, out int count)
    {
        count = 0;
        if (_sos5 == 0)
            return false;
        int needed = 0, result;
        fixed (JitTier* first = versions)
        {
            result = ((delegate* unmanaged[Stdcall]<nint, ulong, int, JitTier*, int, int*, int>)Slot(_sos5, TieredVersionsSlot))(
                _sos5, Out(methodDesc), 0, first, versions.Length, &needed);
        }
        if (result < 0 || needed < 0 || needed > versions.Length)
            return false;
        for (int i = 0; i < needed; i++)
            versions[i].Code = In(versions[i].Code);
        count = needed;
        return true;
    }

    /// <summary>How far the life of an application domain of .NET Framework has gone; null when it cannot be read.</summary>
    public DomainStage? StageOf(ulong domain)
    {
        DomainData data = default;
        int result = ((delegate* unmanaged[Stdcall]<nint, ulong, DomainData*, int>)Slot(_sos, DomainDataSlot))(_sos, Out(domain), &data);
        return result >= 0 ? data.Stage : null;
    }

    /// <summary>The first entry of the runtime's list of code heaps; 0 when it cannot be had.</summary>
    public ulong FirstCodeHeap()
    {
        JitManagerData data = default;
        int needed = 0;
        int result = ((delegate* unmanaged[Stdcall]<nint, int, JitManagerData*, int*, int>)Slot(_sos, JitManagerListSlot))(_sos, 1, &data, &needed);
        return result >= 0 ? In(data.HeapList) : 0;
    }

    public void Dispose()
    {
        Marshal.Release(_sos);
        if (_sos5 != 0)
            Marshal.Release(_sos5);
    }

    private const uint Precompiled = 2;
    private const int Nothing = unchecked((int)0x80004005);     // E_FAIL

    private static object Field(object of, Type type, string name) =>
        type.GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(of)
        ?? throw new NotSupportedException($"this ClrMD has no {type.Name}.{name}");

    private static void* Slot(nint instance, int index) => (*(void***)instance)[UnknownSlots + index];

    /// <summary>The debugging DLL takes and gives 32-bit addresses with their sign extended.</summary>
    private ulong Out(ulong address) => _is32Bit ? (ulong)(int)address : address;

    private ulong In(ulong address) => _is32Bit ? (uint)address : address;

    // The structures of dacprivate.h. Their names there are Dacp...Data.
    private struct DomainData
    {
        public ulong Address, SecurityDescriptor, LowFrequencyHeap, HighFrequencyHeap, StubHeap, LocalBlock, LocalModules;
        public uint Id;
        public int AssemblyCount, FailedAssemblyCount;
        public DomainStage Stage;
    }

    private struct CodeHeaderData
    {
        public ulong GCInfo;
        public uint Kind;                           // 1: compiled in the process, 2: before
        public ulong MethodDesc;
        public ulong MethodStart;
        public uint MethodSize;
        public ulong ColdStart;
        public uint ColdSize;
        public uint HotSize;
    }

    private struct RejitData
    {
        public ulong Id;
        public uint Flags;
        public ulong NativeCode;
    }

    private struct MethodDescData
    {
        public uint HasNativeCode;
        public uint IsDynamic;
        public ushort Slot;
        public ulong NativeCode;
        public ulong NativeCodeSlot;
        public ulong MethodDesc;
        public ulong MethodTable;
        public ulong Module;
        public uint Token;
        public ulong GCInfo;
        public ulong GCStressCopy;
        public ulong DynamicMethodObject;
        public ulong RequestedIP;
        public RejitData Current;
        public RejitData Requested;
        public uint JittedRejitVersions;
    }

    private struct JitManagerData
    {
        public ulong Address;
        public uint Kind;
        public ulong HeapList;
    }
}

/// <summary>One piece of machine code. A method can have several, and each can have a second, rarely used part.</summary>
internal readonly record struct JitCode(ulong MethodDesc, ulong Start, uint Size, ulong ColdStart, uint ColdSize, bool IsPrecompiled)
{
    public bool IsHot(ulong address) => address >= Start && address - Start < Size;

    /// <summary>Whether an address is in one of the two parts. Behind the end of a method there is room up to the next one.</summary>
    public bool Contains(ulong address) => IsHot(address) || (ColdStart != 0 && address >= ColdStart && address - ColdStart < ColdSize);
}

/// <summary>DacpAppDomainDataStage, only those that matter here.</summary>
internal enum DomainStage
{
    Creating = 0,

    /// <summary>No code runs in it any more; what comes next takes it apart.</summary>
    Exited = 6,

    /// <summary>The last one.</summary>
    Closed = 12,
}

/// <param name="Token">0x06000000 for a method that was made at run time.</param>
/// <param name="CurrentCode">Where the code starts that the method uses now.</param>
internal readonly record struct JitMethodData(ulong Module, ulong MethodTable, uint Token, bool IsDynamic, ulong CurrentCode);

/// <summary>DacpTieredVersionData.</summary>
internal struct JitTier
{
    public ulong Code;
    public uint Tier;
    public ulong Node;
}
