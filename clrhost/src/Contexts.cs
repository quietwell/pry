using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Pry.ClrHost;

/// <summary>
/// Makes the CONTEXT that Windows would give for a thread from the registers that the agent reports by name.
/// The offsets are those of winnt.h.
/// </summary>
internal static class Contexts
{
    private const uint X64Flags = 0x100007;      // CONTROL | INTEGER | SEGMENTS
    private const uint X86Flags = 0x10007;

    /// <summary>A register: its name at the agent, where it is, and its size in bytes.</summary>
    internal readonly record struct Slot(string Name, int Offset, int Size);

    public static IReadOnlyList<Slot> X64 { get; } =
    [
        new("segcs", 0x38, 2), new("segss", 0x42, 2), new("eflags", 0x44, 4),
        new("rax", 0x78, 8), new("rcx", 0x80, 8), new("rdx", 0x88, 8), new("rbx", 0x90, 8),
        new("rsp", 0x98, 8), new("rbp", 0xA0, 8), new("rsi", 0xA8, 8), new("rdi", 0xB0, 8),
        new("r8", 0xB8, 8), new("r9", 0xC0, 8), new("r10", 0xC8, 8), new("r11", 0xD0, 8),
        new("r12", 0xD8, 8), new("r13", 0xE0, 8), new("r14", 0xE8, 8), new("r15", 0xF0, 8),
        new("rip", 0xF8, 8),
    ];

    public static IReadOnlyList<Slot> X86 { get; } =
    [
        new("edi", 0x9C, 4), new("esi", 0xA0, 4), new("ebx", 0xA4, 4), new("edx", 0xA8, 4),
        new("ecx", 0xAC, 4), new("eax", 0xB0, 4), new("ebp", 0xB4, 4), new("eip", 0xB8, 4),
        new("segcs", 0xBC, 4), new("eflags", 0xC0, 4), new("esp", 0xC4, 4), new("segss", 0xC8, 4),
    ];

    public static int SizeOf(Architecture architecture) => architecture == Architecture.X86 ? 716 : 1232;

    /// <summary>
    /// The CONTEXT; null when a register is missing. Half a context would give a stack that looks right
    /// and is not.
    /// </summary>
    public static byte[]? Build(Architecture architecture, JsonElement registers)
    {
        bool x86 = architecture == Architecture.X86;
        if (registers.ValueKind != JsonValueKind.Object)
            return null;
        byte[] context = new byte[SizeOf(architecture)];
        BitConverter.TryWriteBytes(context.AsSpan(x86 ? 0 : 0x30), x86 ? X86Flags : X64Flags);
        foreach (Slot slot in x86 ? X86 : X64)
        {
            if (!registers.TryGetProperty(slot.Name, out JsonElement value)
                || value.ValueKind != JsonValueKind.Number || !value.TryGetUInt64(out ulong bits))
                return null;
            for (int i = 0; i < slot.Size; i++)
                context[slot.Offset + i] = (byte)(bits >> (8 * i));
        }
        return context;
    }
}
