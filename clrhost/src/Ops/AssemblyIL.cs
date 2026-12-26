using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Threading;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Whether bytes can run as IL. The flags of a method do not prove that: anybody can write them.
/// <para>
/// What runs is one way through the method, from its first instruction to one that ends it, or round in circles. It leads through
/// instructions that exist and that find on the stack what they take, and never over the end. If there is no such way, it is no IL that could run.
/// That another way is broken proves nothing: the compiler of the runtime does not look at one that a constant condition
/// rules out. What passes can also be machine code by chance, but that is rare.
/// </para>
/// </summary>
internal static class AssemblyIL
{
    private const int Unknown = -1;                 // depth of the stack, after a call
    private const int Convincing = 10_000;          // instructions; machine code does not get that far by chance
    private const int MaxOperand = 4 * Convincing + 8;

    private static readonly Dictionary<int, Step> Steps = typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null)!).Where(o => o.OpCodeType != OpCodeType.Nternal)
        .ToDictionary(o => (int)(ushort)o.Value, o => new Step(o.OperandType, o.FlowControl, CountOf(o.StackBehaviourPop), CountOf(o.StackBehaviourPush)));

    /// <summary>The instructions of the method body that starts here, by its header; empty when there is none. They can end behind the file.</summary>
    public static (int Offset, long Size) CodeAt(ReadOnlySpan<byte> file, int offset)
    {
        const int FatHeader = 12;
        ReadOnlySpan<byte> header = file[Math.Clamp(offset, 0, file.Length)..];
        if (!header.IsEmpty && (header[0] & 3) == 2)
            return header[0] >> 2 == 0 ? default : (offset + 1, header[0] >> 2);
        if (header.Length >= FatHeader && (header[0] & 3) == 3 && header[1] >> 4 >= FatHeader / 4)
            return BinaryPrimitives.ReadUInt32LittleEndian(header[4..]) is var size and not 0 ? (offset + 4 * (header[1] >> 4), size) : default;
        return default;
    }

    /// <param name="code">The instructions, as far as there are any bytes.</param>
    /// <param name="cancelled">Ends the search with an exception.</param>
    /// <param name="zeros">How many zero bytes follow in memory: Windows fills up a section with them.</param>
    public static bool CanRun(ReadOnlySpan<byte> code, CancellationToken cancelled, long zeros = 0)
    {
        if (zeros > 0)
        {
            // Zero is the instruction that does nothing, so no way ends among them. But the operand of the last one can lie there.
            byte[] longer = new byte[code.Length + (int)Math.Min(zeros, MaxOperand)];
            code.CopyTo(longer);
            code = longer;
        }
        // Each instruction with the depth of the stack before it, and those that lead there. What fails takes away one way from them.
        var ways = new Dictionary<(int At, int Depth), (int Left, List<(int, int)> From)>();
        var open = new Stack<(int At, int Depth)>();
        var failed = new Stack<(int At, int Depth)>();
        var next = new List<int>();
        ways[(0, 0)] = (0, []);
        open.Push((0, 0));
        while (open.TryPop(out (int At, int Depth) here))
        {
            if (ways.Count > Convincing)
                return true;
            if ((ways.Count & 0xFF) == 0)
                cancelled.ThrowIfCancellationRequested();
            next.Clear();
            bool isEnd = false;
            if (!TryStep(code, here.At, here.Depth, next, out int depth, ref isEnd))
                next.Clear();
            else if (isEnd)
                return true;
            ways[here] = ways[here] with { Left = next.Count };
            if (next.Count == 0)
                failed.Push(here);
            foreach (int at in next)
            {
                if (ways.TryGetValue((at, depth), out (int, List<(int, int)> From) known))
                {
                    known.From.Add(here);
                }
                else
                {
                    ways[(at, depth)] = (0, [here]);
                    open.Push((at, depth));
                }
            }
        }
        // Everything is known now, and no way comes to an end. If something is left when all that failed is gone, it goes round in circles.
        while (failed.TryPop(out (int, int) one))
        {
            foreach ((int, int) from in ways[one].From)
            {
                (int left, List<(int, int)> to) = ways[from];
                ways[from] = (left - 1, to);
                if (left == 1)
                    failed.Push(from);
            }
            ways.Remove(one);
        }
        return ways.Count != 0;
    }

    /// <summary>One instruction. False when it cannot run.</summary>
    /// <param name="code">The method.</param>
    /// <param name="at">Where the instruction is.</param>
    /// <param name="depth">Of the stack before it.</param>
    /// <param name="next">Where it can go on; several times the same place when several ways lead there.</param>
    /// <param name="after">The depth of the stack after it.</param>
    /// <param name="isEnd">Whether it ends the method.</param>
    private static bool TryStep(ReadOnlySpan<byte> code, int at, int depth, List<int> next, out int after, ref bool isEnd)
    {
        after = depth;
        if (at < 0 || at >= code.Length)
            return false;
        int op = code[at++];
        if (op == 0xFE && at < code.Length)
            op = op << 8 | code[at++];
        if (op == OpNo)                             // the prefix "no.", which OpCodes lacks
        {
            next.Add(at + 1);
            return true;
        }
        if (!Steps.TryGetValue(op, out Step step) || SizeOf(step.Operand, code[Math.Min(at, code.Length)..]) is not int size)
            return false;
        int behind = at + size;
        if (depth != Unknown && step.Pops != Unknown && depth < step.Pops)
            return false;
        after = op is OpLeave or OpLeaveShort ? 0
            : depth == Unknown || step.Pops == Unknown || step.Pushes == Unknown ? Unknown : depth - step.Pops + step.Pushes;
        switch (step.Operand)
        {
            case OperandType.ShortInlineBrTarget:
                next.Add(behind + (sbyte)code[at]);
                break;
            case OperandType.InlineBrTarget:
                next.Add(unchecked(behind + BinaryPrimitives.ReadInt32LittleEndian(code[at..])));
                break;
            case OperandType.InlineSwitch when size / 4 > Convincing:
                isEnd = true;                       // as good as
                break;
            case OperandType.InlineSwitch:
                for (int i = at + 4; i < behind; i += 4)
                    next.Add(unchecked(behind + BinaryPrimitives.ReadInt32LittleEndian(code[i..])));
                break;
        }
        if (step.Flow is FlowControl.Return or FlowControl.Throw || op == OpJmp)
            isEnd = true;
        else if (step.Flow != FlowControl.Branch)
            next.Add(behind);
        return true;
    }

    private const int OpNo = 0xFE19, OpJmp = 0x27, OpLeave = 0xDD, OpLeaveShort = 0xDE;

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
