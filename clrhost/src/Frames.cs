using System;
using System.Buffers.Binary;
using System.IO;

namespace Pry.ClrHost;

internal enum FrameType : byte
{
    Call = 1,
    Result = 2,
    Read = 3,
    Data = 4,
    Cancel = 5,
    Hello = 7,
}

internal readonly record struct Frame(FrameType Type, uint Id, byte[] Payload);

/// <summary>Bytes wanted from the target.</summary>
internal readonly record struct Chunk(ulong Address, int Size);

/// <summary>Why reading ended before its time. The first four are the status of a DATA frame.</summary>
internal enum StopReason : byte
{
    None,
    ReadBudget,
    Timeout,
    Channel,
    Cancelled,

    /// <summary>Not from the other side: see <see cref="WastedMemory"/>.</summary>
    HelperMemory,
}

/// <summary>The other side broke the protocol; the connection is of no more use.</summary>
internal sealed class FrameException(string message) : Exception(message);

/// <summary>The wire format between pry and the helper: a 12-byte header, then the payload.</summary>
internal static class Frames
{
    public const int MaxPayload = 16 << 20;
    public const int MaxChunks = 64;         // of one READ
    public const int MaxRead = 8 << 20;      // bytes of one READ, all chunks together

    private const int HeaderSize = 12;
    private const int DataHeaderSize = 8;

    /// <summary>The next frame; null when the stream ends, inside a frame or not.</summary>
    public static Frame? Read(Stream input)
    {
        Span<byte> header = stackalloc byte[HeaderSize];
        if (input.ReadAtLeast(header, HeaderSize, throwOnEndOfStream: false) < HeaderSize)
            return null;

        uint length = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (length > MaxPayload)
            throw new FrameException($"a frame claims {length} bytes");
        if ((header[5] | header[6] | header[7]) != 0)
            throw new FrameException("a reserved header field is not zero");
        var type = (FrameType)header[4];
        if (!Enum.IsDefined(type))
            throw new FrameException($"unknown frame type {header[4]}");

        byte[] payload = new byte[length];
        if (input.ReadAtLeast(payload, payload.Length, throwOnEndOfStream: false) < payload.Length)
            return null;
        return new Frame(type, BinaryPrimitives.ReadUInt32LittleEndian(header[8..]), payload);
    }

    public static void Write(Stream output, FrameType type, uint id, ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxPayload)
            throw new FrameException($"a payload of {payload.Length} bytes is over the limit");
        Span<byte> header = stackalloc byte[HeaderSize];
        header.Clear();
        BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)payload.Length);
        header[4] = (byte)type;
        BinaryPrimitives.WriteUInt32LittleEndian(header[8..], id);
        output.Write(header);
        output.Write(payload);
        output.Flush();
    }

    /// <summary>The payload of a READ.</summary>
    public static byte[] EncodeRead(uint callId, ReadOnlySpan<Chunk> chunks)
    {
        byte[] payload = new byte[8 + chunks.Length * 12];
        Span<byte> rest = payload;
        BinaryPrimitives.WriteUInt32LittleEndian(rest, callId);
        BinaryPrimitives.WriteUInt32LittleEndian(rest[4..], (uint)chunks.Length);
        rest = rest[8..];
        foreach (Chunk chunk in chunks)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(rest, chunk.Address);
            BinaryPrimitives.WriteUInt32LittleEndian(rest[8..], (uint)chunk.Size);
            rest = rest[12..];
        }
        return payload;
    }

    /// <summary>
    /// Takes apart the DATA that answers a READ of <paramref name="wanted"/>. <paramref name="got"/> is
    /// what the target gave of each chunk: a prefix of it, empty when it refused.
    /// </summary>
    public static StopReason DecodeData(byte[] payload, ReadOnlySpan<Chunk> wanted, Span<ArraySegment<byte>> got)
    {
        if (payload.Length < DataHeaderSize)
            throw new FrameException("a DATA is cut short");
        var status = (StopReason)payload[0];
        if (status > StopReason.Channel || (payload[1] | payload[2] | payload[3]) != 0)
            throw new FrameException("a DATA has an unknown status");
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(payload.AsSpan(4));
        if (count != wanted.Length)
            throw new FrameException($"a DATA answers {count} chunks instead of {wanted.Length}");

        int at = DataHeaderSize;
        for (int i = 0; i < wanted.Length; i++)
        {
            if (payload.Length - at < 4)
                throw new FrameException("a DATA is cut short");
            uint size = BinaryPrimitives.ReadUInt32LittleEndian(payload.AsSpan(at));
            at += 4;
            if (size > wanted[i].Size || size > payload.Length - at)
                throw new FrameException($"a DATA has {size} bytes for a chunk of {wanted[i].Size}");
            got[i] = new ArraySegment<byte>(payload, at, (int)size);
            at += (int)size;
        }
        if (at != payload.Length)
            throw new FrameException("a DATA has bytes left over");
        return status;
    }
}
