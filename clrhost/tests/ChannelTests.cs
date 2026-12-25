using System;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>The helper's side of the connection, with this test as pry on the other end of two pipes.</summary>
public sealed class ChannelTests : IDisposable
{
    private static readonly TimeSpan s_soon = TimeSpan.FromSeconds(20);

    private readonly AnonymousPipeServerStream _toHelper = new(PipeDirection.Out);
    private readonly AnonymousPipeServerStream _fromHelper = new(PipeDirection.In);
    private readonly Channel _channel;
    private readonly Task _listening;

    public ChannelTests()
    {
        _channel = new Channel(new AnonymousPipeClientStream(PipeDirection.In, _toHelper.ClientSafePipeHandle),
                               new AnonymousPipeClientStream(PipeDirection.Out, _fromHelper.ClientSafePipeHandle));
        _listening = Task.Factory.StartNew(_channel.Listen, TaskCreationOptions.LongRunning);
    }

    public void Dispose()
    {
        _toHelper.Dispose();
        _fromHelper.Dispose();
    }

    private void Say(FrameType type, uint id, params byte[] payload) => Frames.Write(_toHelper, type, id, payload);

    private Task<(StopReason Stop, byte[] Got)> StartRead(ulong address = 0x10000) => Task.Factory.StartNew(() =>
    {
        var got = new ArraySegment<byte>[1];
        StopReason stop = _channel.Read([new Chunk(address, 4)], got);
        return (stop, got[0].Array is null ? [] : got[0].ToArray());
    }, TaskCreationOptions.LongRunning);

    private static byte[] Data(params byte[] bytes) =>
        [0, 0, 0, 0, 1, 0, 0, 0, .. BitConverter.GetBytes(bytes.Length), .. bytes];

    [Fact]
    public async Task A_read_is_answered_by_its_data()
    {
        Say(FrameType.Call, 5, 42);
        Assert.Equal([42], _channel.NextCall()!.Value.Payload);

        Task<(StopReason Stop, byte[] Got)> reading = StartRead(0x1234_5678_9ABC);
        Frame read = Frames.Read(_fromHelper)!.Value;
        Say(FrameType.Data, read.Id + 1, Data(9, 9, 9, 9));             // for somebody else: ignored
        Say(FrameType.Data, read.Id, Data(1, 2, 3));

        (StopReason stop, byte[] got) = await reading.WaitAsync(s_soon);
        Assert.Equal(StopReason.None, stop);
        Assert.Equal([1, 2, 3], got);
        Assert.Equal(FrameType.Read, read.Type);
        Assert.Equal([5, 0, 0, 0, 1, 0, 0, 0, 0xBC, 0x9A, 0x78, 0x56, 0x34, 0x12, 0, 0, 4, 0, 0, 0], read.Payload);
    }

    [Fact]
    public async Task A_cancel_ends_a_read_that_waits_and_all_later_ones()
    {
        Say(FrameType.Call, 5);
        _channel.NextCall();
        Task<(StopReason Stop, byte[] Got)> reading = StartRead();
        Frames.Read(_fromHelper);

        Say(FrameType.Cancel, 4);                                        // of an earlier call: ignored
        await Task.Delay(50);
        Assert.False(reading.IsCompleted);
        Say(FrameType.Cancel, 5);

        Assert.Equal(StopReason.Cancelled, (await reading.WaitAsync(s_soon)).Stop);
        Assert.Equal(StopReason.Cancelled, (await StartRead().WaitAsync(s_soon)).Stop);
        Assert.True(_channel.Cancelled.IsCancellationRequested);
    }

    [Fact]
    public async Task The_next_call_is_not_cancelled_by_the_last_one()
    {
        Say(FrameType.Call, 5);
        _channel.NextCall();
        Say(FrameType.Cancel, 5);
        Assert.Equal(StopReason.Cancelled, (await StartRead().WaitAsync(s_soon)).Stop);
        _channel.Answer(5, [7]);
        Assert.Equal((FrameType.Result, 5u), Frames.Read(_fromHelper) is Frame f ? (f.Type, f.Id) : default);

        Say(FrameType.Call, 6);
        _channel.NextCall();
        Task<(StopReason Stop, byte[] Got)> reading = StartRead();
        Say(FrameType.Data, Frames.Read(_fromHelper)!.Value.Id, Data(1));

        Assert.Equal(StopReason.None, (await reading.WaitAsync(s_soon)).Stop);
    }

    [Fact]
    public async Task The_end_of_the_input_ends_a_read_and_the_calls()
    {
        Say(FrameType.Call, 5);
        _channel.NextCall();
        Task<(StopReason Stop, byte[] Got)> reading = StartRead();
        Frames.Read(_fromHelper);

        _toHelper.Dispose();

        Assert.Equal(StopReason.Cancelled, (await reading.WaitAsync(s_soon)).Stop);
        await _listening.WaitAsync(s_soon);
        Assert.Null(_channel.NextCall());
    }

    [Fact]
    public async Task A_call_during_a_call_breaks_the_protocol()
    {
        Say(FrameType.Call, 5);
        Say(FrameType.Call, 6);

        await Assert.ThrowsAsync<FrameException>(() => _listening.WaitAsync(s_soon));
    }

    [Theory]
    [InlineData((byte)FrameType.Result)]
    [InlineData((byte)FrameType.Read)]
    [InlineData((byte)FrameType.Hello)]
    public async Task A_frame_that_only_the_helper_sends_breaks_the_protocol(byte type)
    {
        Say((FrameType)type, 1);

        await Assert.ThrowsAsync<FrameException>(() => _listening.WaitAsync(s_soon));
    }
}
