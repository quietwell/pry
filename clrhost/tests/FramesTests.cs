using System;
using System.Buffers.Binary;
using System.IO;
using System.Linq;
using Xunit;

namespace Pry.ClrHost.Tests;

public class FramesTests
{
    /// <summary>Gives a few bytes at a time, as a pipe does.</summary>
    private sealed class Drip(byte[] bytes, int step) : MemoryStream(bytes)
    {
        public override int Read(Span<byte> buffer) => base.Read(buffer[..Math.Min(step, buffer.Length)]);

        public override int Read(byte[] buffer, int offset, int count) => base.Read(buffer, offset, Math.Min(step, count));
    }

    private static byte[] Encode(byte type, uint id, byte[] payload, uint? length = null, byte reserved = 0)
    {
        byte[] frame = new byte[12 + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(frame, length ?? (uint)payload.Length);
        frame[4] = type;
        frame[6] = reserved;
        BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(8), id);
        payload.CopyTo(frame, 12);
        return frame;
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(4096)]
    public void Frames_split_across_reads_are_put_together(int step)
    {
        byte[] large = Enumerable.Range(0, 5000).Select(i => (byte)i).ToArray();
        using var stream = new Drip([.. Encode(1, 7, large), .. Encode(5, 8, [])], step);

        Frame? first = Frames.Read(stream), second = Frames.Read(stream);

        Assert.Equal((FrameType.Call, 7u), (first!.Value.Type, first.Value.Id));
        Assert.Equal(large, first.Value.Payload);
        Assert.Equal((FrameType.Cancel, 8u), (second!.Value.Type, second.Value.Id));
        Assert.Empty(second.Value.Payload);
        Assert.Null(Frames.Read(stream));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]           // inside the header
    [InlineData(12)]          // before the payload
    [InlineData(14)]          // inside the payload
    public void The_end_of_the_stream_is_no_frame_and_no_error(int length)
    {
        using var stream = new MemoryStream(Encode(1, 7, new byte[10])[..length]);

        Assert.Null(Frames.Read(stream));
    }

    [Fact]
    public void An_oversized_frame_is_refused_before_its_payload_is_read()
    {
        using var stream = new MemoryStream(Encode(1, 7, [], Frames.MaxPayload + 1));

        Assert.Throws<FrameException>(() => Frames.Read(stream));
        Assert.Equal(12, stream.Position);
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(6, 0)]
    [InlineData(255, 0)]
    [InlineData(1, 1)]        // a reserved field
    public void An_unknown_frame_is_refused(byte type, byte reserved)
    {
        using var stream = new MemoryStream(Encode(type, 7, [], reserved: reserved));

        Assert.Throws<FrameException>(() => Frames.Read(stream));
    }

    [Fact]
    public void What_is_written_is_what_is_read()
    {
        using var stream = new MemoryStream();
        Frames.Write(stream, FrameType.Result, 0xFFFFFFFF, [1, 2, 3]);
        stream.Position = 0;

        Frame frame = Frames.Read(stream)!.Value;

        Assert.Equal((FrameType.Result, 0xFFFFFFFF), (frame.Type, frame.Id));
        Assert.Equal([1, 2, 3], frame.Payload);
        Assert.Throws<FrameException>(() => Frames.Write(stream, FrameType.Result, 1, new byte[Frames.MaxPayload + 1]));
    }

    private static readonly Chunk[] s_wanted = [new(0x1000, 4), new(0x2000, 4)];

    private static byte[] Data(byte status, uint count, params byte[][] chunks)
    {
        using var payload = new MemoryStream();
        payload.Write([status, 0, 0, 0]);
        payload.Write(BitConverter.GetBytes(count));
        foreach (byte[] chunk in chunks)
        {
            payload.Write(BitConverter.GetBytes(chunk.Length));
            payload.Write(chunk);
        }
        return payload.ToArray();
    }

    [Fact]
    public void Data_gives_the_prefix_of_every_chunk()
    {
        var got = new ArraySegment<byte>[2];

        StopReason stop = Frames.DecodeData(Data(0, 2, [1, 2], []), s_wanted, got);

        Assert.Equal(StopReason.None, stop);
        Assert.Equal([1, 2], got[0].ToArray());
        Assert.Equal(0, got[1].Count);
    }

    [Theory]
    [InlineData(1, "ReadBudget")]
    [InlineData(2, "Timeout")]
    [InlineData(3, "Channel")]
    public void Data_tells_why_reading_ended(byte status, string reason) =>
        Assert.Equal(reason, Frames.DecodeData(Data(status, 2, [], []), s_wanted, new ArraySegment<byte>[2]).ToString());

    public static TheoryData<byte[]> BadData => new()
    {
        Array.Empty<byte>(),
        Data(4, 2, [], []),                               // an unknown status
        Data(0, 1, []),                                   // for another READ
        Data(0, 2, [1, 2, 3, 4, 5], []),                  // more than was asked for
        Data(0, 2, [1]),                                  // a chunk is missing
        (byte[])[.. Data(0, 2, [1], []), 0],              // too long
        (byte[])[0, 0, 0, 0, 2, 0, 0, 0, 255, 255, 255, 255],     // a size of 4 GiB
    };

    [Theory]
    [MemberData(nameof(BadData))]
    public void Malformed_data_is_refused(byte[] payload) =>
        Assert.Throws<FrameException>(() => Frames.DecodeData(payload, s_wanted, new ArraySegment<byte>[2]));
}
