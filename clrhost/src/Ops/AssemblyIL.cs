using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Threading;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Whether bytes can run as IL. The flags of a method do not prove that: anybody can write them. A runtime runs a method
/// only when every way from its first instruction on leads through instructions that exist, that find on the stack what
/// they take, and that never run over the end. So what does not pass here is no IL that could run. What passes is most
/// likely IL: of 1,666 methods that C++ compilers made machine code of, none did.
/// </summary>
internal static class AssemblyIL
{
    private const int Unknown = -1;                 // depth of the stack, after a call
    private const int Convincing = 10_000;          // instructions; machine code does not get that far by chance

    private static readonly Dictionary<int, Step> Steps = typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null)!).Where(o => o.OpCodeType != OpCodeType.Nternal)
        .ToDictionary(o => (int)(ushort)o.Value, o => new Step(o.OperandType, o.FlowControl, CountOf(o.StackBehaviourPop), CountOf(o.StackBehaviourPush)));

    /// <summary>The instructions of the method body that starts here, by its header; empty when there is none.</summary>
    public static Piece CodeAt(ReadOnlySpan<byte> file, int offset)
    {
        const int FatHeader = 12;
        ReadOnlySpan<byte> header = file[Math.Clamp(offset, 0, file.Length)..];
        long start, size;
        if (!header.IsEmpty && (header[0] & 3) == 2)
            (start, size) = (1, header[0] >> 2);
        else if (header.Length >= FatHeader && (header[0] & 3) == 3 && header[1] >> 4 >= FatHeader / 4)
            (start, size) = (4 * (header[1] >> 4), BinaryPrimitives.ReadUInt32LittleEndian(header[4..]));
        else
            return default;
        return size != 0 && start + size <= header.Length ? new Piece(offset + (int)start, (int)size) : default;
    }

    public static bool CanRun(ReadOnlySpan<byte> code, CancellationToken cancelled)
    {
        var seen = new HashSet<int>();
        var open = new Stack<(int At, int Depth)>([(0, 0)]);
        while (open.TryPop(out (int At, int Depth) way))
        {
            (int at, int depth) = way;
            while (seen.Add(at))
            {
                if (seen.Count > Convincing)
                    return true;
                if ((seen.Count & 0xFF) == 0)
                    cancelled.ThrowIfCancellationRequested();
                if (at < 0 || at >= code.Length)
                    return false;
                int op = code[at++];
                if (op == 0xFE && at < code.Length)
                    op = op << 8 | code[at++];
                if (op == 0xFE19)                    // the prefix "no.", which OpCodes lacks
                {
                    at++;
                    continue;
                }
                if (!Steps.TryGetValue(op, out Step step) || SizeOf(step.Operand, code[at..]) is not int size)
                    return false;
                int next = at + size;
                if (depth != Unknown && step.Pops != Unknown && depth < step.Pops)
                    return false;
                depth = depth == Unknown || step.Pops == Unknown || step.Pushes == Unknown ? Unknown : depth - step.Pops + step.Pushes;
                if (op is OpLeave or OpLeaveShort)
                    depth = 0;
                switch (step.Operand)
                {
                    case OperandType.ShortInlineBrTarget:
                        open.Push((next + (sbyte)code[at], depth));
                        break;
                    case OperandType.InlineBrTarget:
                        open.Push((next + BinaryPrimitives.ReadInt32LittleEndian(code[at..]), depth));
                        break;
                    case OperandType.InlineSwitch when size / 4 > Convincing:
                        return true;
                    case OperandType.InlineSwitch:
                        for (int i = at + 4; i < next; i += 4)
                            open.Push((next + BinaryPrimitives.ReadInt32LittleEndian(code[i..]), depth));
                        break;
                }
                if (step.Flow is FlowControl.Branch or FlowControl.Return or FlowControl.Throw || op == OpJmp)
                    break;
                at = next;
            }
        }
        return true;
    }

    private const int OpJmp = 0x27, OpLeave = 0xDD, OpLeaveShort = 0xDE;

    /// <summary>The size of an operand; null when the code ends before it does.</summary>
    private static int? SizeOf(OperandType operand, ReadOnlySpan<byte> rest)
    {
        long size = operand switch
        {
            OperandType.InlineNone => 0,
            OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
            OperandType.InlineVar => 2,
            OperandType.InlineI8 or OperandType.InlineR => 8,
            OperandType.InlineSwitch => rest.Length < 4 ? long.MaxValue : 4 + 4L * BinaryPrimitives.ReadUInt32LittleEndian(rest),
            _ => 4,
        };
        return size <= rest.Length ? (int)size : null;
    }

    /// <summary>How many values that are; the names have one part for each, as in Popref_popi_pop1.</summary>
    private static int CountOf(StackBehaviour how) => how switch
    {
        StackBehaviour.Pop0 or StackBehaviour.Push0 => 0,
        StackBehaviour.Varpop or StackBehaviour.Varpush => Unknown,
        _ => how.ToString().Count(c => c == '_') + 1,
    };

    private readonly record struct Step(OperandType Operand, FlowControl Flow, int Pops, int Pushes);
}
