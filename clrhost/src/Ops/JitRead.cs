using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text.Json;

namespace Pry.ClrHost.Ops;

/// <summary>
/// The bytes of pieces of code that <c>jit_map</c> has listed. Each is looked up again: code that is gone, or whose
/// place belongs to another method by now, is not given.
/// <para>
/// Args: <c>bodies</c>, a list of start and method descriptor. Data: <c>sizes</c>, for each in this order the sizes of its two
/// parts, or null; <c>packed</c>, the bytes of all of them one after the other, compressed with zlib, as base64. When
/// they do not fit into one answer, <c>sizes</c> is shorter than the list, and the caller asks for the rest.
/// </para>
/// </summary>
internal sealed class JitRead : IOp
{
    private const int MaxPacked = 9 << 20;
    private const long MaxBytes = 64 << 20;
    private const uint Neighbour = 0x1000;

    public string Name => "jit_read";

    public object Run(Session s, JsonElement args)
    {
        (ulong Start, ulong Method)[] bodies = Args.List(args, "bodies").Select(b =>
            b.ValueKind == JsonValueKind.Array && b.GetArrayLength() == 2 ? (Args.Address(b[0], "bodies"), Args.Address(b[1], "bodies"))
            : throw new OpException("bad_arg", "'bodies' has to be a list of pairs")).ToArray();
        var sizes = new List<uint[]?>();
        var buffer = new MemoryStream();
        using (var zlib = new ZLibStream(buffer, CompressionLevel.Fastest, leaveOpen: true))
        {
            s.Attempt(() =>
            {
                using var dac = new JitDac(s.Runtime(args));
                s.Reader.Walk(Extents(bodies.Select(b => b.Start)));
                long bytes = 0;
                foreach ((ulong start, ulong method) in bodies)
                {
                    if (s.IsStopped || buffer.Length > MaxPacked || bytes > MaxBytes)
                        break;
                    byte[]? code = Read(s, dac, start, method, out uint[]? size);
                    if (s.IsStopped)
                        break;
                    sizes.Add(size);
                    zlib.Write(code ?? []);
                    bytes += code?.Length ?? 0;
                }
            });
        }
        return new { sizes, packed = Convert.ToBase64String(buffer.ToArray()) };
    }

    private static byte[]? Read(Session s, JitDac dac, ulong start, ulong method, out uint[]? size)
    {
        size = null;
        if (!dac.TryGetCode(start, out JitCode code) || code.Start != start || code.MethodDesc != method
            || code.Size > JitWalk.MaxCodeSize || code.ColdSize > JitWalk.MaxCodeSize)
            return null;
        byte[] bytes = new byte[code.Size + code.ColdSize];
        if (s.Reader.Read(code.Start, bytes.AsSpan(0, (int)code.Size)) != code.Size
            || s.Reader.Read(code.ColdStart, bytes.AsSpan((int)code.Size)) != code.ColdSize)
            return null;
        size = [code.Size, code.ColdSize];
        return bytes;
    }

    /// <summary>The pages of the code, so that neighbours come in one piece.</summary>
    private static List<Extent> Extents(IEnumerable<ulong> starts)
    {
        var extents = new List<Extent>();
        foreach (ulong start in starts.Order())
        {
            ulong end = start + Neighbour;
            if (extents.Count > 0 && start <= extents[^1].End)
                extents[^1] = extents[^1] with { End = Math.Max(end, extents[^1].End) };
            else
                extents.Add(new Extent(start, end));
        }
        return extents;
    }
}
