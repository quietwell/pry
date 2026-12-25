using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// The register offsets, compared with what Windows says of a real thread. That thread loads a value of its
/// own into every register and then spins until it is let go.
/// </summary>
public sealed unsafe class ContextTests : IDisposable
{
    private const uint ContextFlagsX64 = 0x100007, ContextFlagsX86 = 0x10007;

    private static readonly Architecture s_arch = RuntimeInformation.ProcessArchitecture;

    private readonly byte* _memory = (byte*)VirtualAlloc(null, 0x1000, 0x3000, 0x40);
    private nint _thread;

    [DllImport("kernel32")]
    private static extern void* VirtualAlloc(void* at, nuint size, uint type, uint protection);

    [DllImport("kernel32")]
    private static extern bool VirtualFree(void* at, nuint size, uint type);

    [DllImport("kernel32")]
    private static extern nint CreateThread(void* security, nuint stack, void* start, void* argument, uint flags, uint* id);

    [DllImport("kernel32")]
    private static extern uint SuspendThread(nint thread);

    [DllImport("kernel32")]
    private static extern uint ResumeThread(nint thread);

    [DllImport("kernel32")]
    private static extern bool GetThreadContext(nint thread, byte* context);

    [DllImport("kernel32")]
    private static extern uint WaitForSingleObject(nint thread, uint ms);

    [DllImport("kernel32")]
    private static extern bool CloseHandle(nint handle);

    [Fact]
    public void Every_register_is_where_windows_puts_it()
    {
        Dictionary<string, ulong> expected = Run(out byte[] real);

        IReadOnlyList<Contexts.Slot> slots = s_arch == Architecture.X86 ? Contexts.X86 : Contexts.X64;
        Assert.Equal(expected.Keys.Order(), slots.Select(s => s.Name).Order());
        foreach (Contexts.Slot slot in slots)
        {
            ulong value = 0;
            for (int i = slot.Size - 1; i >= 0; i--)
                value = value << 8 | real[slot.Offset + i];
            Assert.True(expected[slot.Name] == value, $"{slot.Name}: 0x{expected[slot.Name]:x} is not 0x{value:x}");
        }

        byte[] built = Contexts.Build(s_arch, JsonSerializer.SerializeToElement(expected))!;
        Assert.Equal(Contexts.SizeOf(s_arch), built.Length);
        int flags = s_arch == Architecture.X86 ? 0 : 0x30;
        Assert.Equal(real[flags..(flags + 4)], built[flags..(flags + 4)]);
        foreach (Contexts.Slot slot in slots)
            Assert.Equal(real[slot.Offset..(slot.Offset + slot.Size)], built[slot.Offset..(slot.Offset + slot.Size)]);
    }

    [Theory]
    [InlineData(Architecture.X64, 1232)]
    [InlineData(Architecture.X86, 716)]
    public void Half_a_context_is_none(Architecture architecture, int size)
    {
        IReadOnlyList<Contexts.Slot> slots = architecture == Architecture.X86 ? Contexts.X86 : Contexts.X64;
        Dictionary<string, object> all = slots.ToDictionary(s => s.Name, _ => (object)1UL);
        Assert.Equal(size, Contexts.Build(architecture, JsonSerializer.SerializeToElement(all))!.Length);

        foreach (Contexts.Slot slot in slots)
        {
            var less = new Dictionary<string, object>(all);
            less.Remove(slot.Name);
            Assert.Null(Contexts.Build(architecture, JsonSerializer.SerializeToElement(less)));
            less[slot.Name] = "0x1";
            Assert.Null(Contexts.Build(architecture, JsonSerializer.SerializeToElement(less)));
        }
        Assert.Null(Contexts.Build(architecture, default));
        Assert.Null(Contexts.Build(architecture, JsonSerializer.SerializeToElement(new { })));
    }

    /// <summary>Runs the thread to its endless loop; what is in its registers there, and its CONTEXT.</summary>
    private Dictionary<string, ulong> Run(out byte[] context)
    {
        bool x86 = s_arch == Architecture.X86;
        string[] loaded = x86 ? ["eax", "ecx", "edx", "ebx", "ebp", "esi", "edi"]
            : ["rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
        byte* data = _memory + 0x800;
        var expected = new Dictionary<string, ulong>();
        var code = new List<byte>();
        code.AddRange([0x53, 0x55, 0x56, 0x57]);                                   // push rbx, rbp, rsi, rdi
        if (!x86)
            code.AddRange([0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]);       // push r12..r15
        Load("rax", (ulong)data);
        if (!x86)
            code.Add(0x48);
        code.AddRange([0x89, 0x20]);                                               // mov [rax], rsp
        code.AddRange([0x9C, 0x8F, 0x40, 0x08]);                                   // pushf; pop [rax+8]
        code.AddRange([0x8C, 0x48, 0x10, 0x8C, 0x50, 0x18]);                       // mov [rax+16], cs; mov [rax+24], ss
        for (int i = 0; i < loaded.Length; i++)
        {
            ulong value = 0x0101_0101_0101_0101UL * (uint)(0x11 + i) ^ 0x8070_6050_4030_2010;
            expected[loaded[i]] = x86 ? (uint)value : value;
            Load(loaded[i], value);
        }
        int loop = code.Count;
        code.AddRange([0xEB, 0xFE]);                                               // jmp to itself
        if (!x86)
            code.AddRange([0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C]);
        code.AddRange([0x5F, 0x5E, 0x5D, 0x5B, 0x31, 0xC0]);
        code.AddRange(x86 ? [0xC2, 0x04, 0x00] : [0xC3]);                          // ret
        code.CopyTo(new Span<byte>(_memory, 0x800));
        expected[x86 ? "eip" : "rip"] = (ulong)(_memory + loop);

        _thread = CreateThread(null, 0, _memory, null, 0, null);
        Assert.NotEqual(0, _thread);
        context = new byte[Contexts.SizeOf(s_arch)];
        byte* aligned = (byte*)NativeMemory.AlignedAlloc((nuint)context.Length, 16);
        try
        {
            for (int tries = 0; ; tries++)
            {
                Assert.True(tries < 2000, "the thread does not get to its loop");
                new Span<byte>(aligned, context.Length).Clear();
                *(uint*)(aligned + (x86 ? 0 : 0x30)) = x86 ? ContextFlagsX86 : ContextFlagsX64;
                Assert.NotEqual(uint.MaxValue, SuspendThread(_thread));
                Assert.True(GetThreadContext(_thread, aligned));
                ulong at = x86 ? *(uint*)(aligned + 0xB8) : *(ulong*)(aligned + 0xF8);
                if (at == (ulong)(_memory + loop))
                    break;
                ResumeThread(_thread);
                Thread.Sleep(1);
            }
            new Span<byte>(aligned, context.Length).CopyTo(context);
        }
        finally
        {
            NativeMemory.AlignedFree(aligned);
        }
        expected[x86 ? "esp" : "rsp"] = *(nuint*)data;
        expected["eflags"] = *(uint*)(data + 8);
        expected["segcs"] = *(ushort*)(data + 16);
        expected["segss"] = *(ushort*)(data + 24);

        _memory[loop + 1] = 0;                                                     // the jump now goes on
        ResumeThread(_thread);
        Assert.Equal(0u, WaitForSingleObject(_thread, 10_000));
        return expected;

        void Load(string register, ulong value)
        {
            string[] order = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
            int number = Array.IndexOf(order, register[1..]);
            if (!x86)
                code.Add((byte)(number < 0 ? 0x49 : 0x48));
            code.Add((byte)(0xB8 + (number < 0 ? int.Parse(register[1..]) - 8 : number)));
            code.AddRange(x86 ? BitConverter.GetBytes((uint)value) : BitConverter.GetBytes(value));
        }
    }

    public void Dispose()
    {
        if (_thread != 0)
            CloseHandle(_thread);
        VirtualFree(_memory, 0, 0x8000);
    }
}
