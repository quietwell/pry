using System;
using System.Collections.Concurrent;
using System.IO;
using System.Threading;

namespace Pry.ClrHost;

/// <summary>Where the memory of a live target comes from.</summary>
internal interface IMemorySource
{
    /// <summary>
    /// Fills <paramref name="got"/> with what the target gave of each chunk: a prefix, empty when it
    /// refused. Anything but <see cref="StopReason.None"/> means that no more reads will be served.
    /// </summary>
    StopReason Read(ReadOnlySpan<Chunk> wanted, Span<ArraySegment<byte>> got);
}

/// <summary>
/// The connection to pry. One thread runs <see cref="Listen"/> and owns the input; the thread that works
/// on the calls does everything else. Only that one waits for a READ, and a CANCEL ends its wait.
/// </summary>
internal sealed class Channel(Stream input, Stream output) : IMemorySource
{
    private readonly object _gate = new();
    private readonly BlockingCollection<Frame> _calls = new();

    // guarded by _gate
    private uint _callId;                       // 0 between two calls
    private CancellationTokenSource _call = new();
    private uint _readId;
    private Chunk[]? _wanted;                   // of the READ in hand, until its DATA is here
    private ArraySegment<byte>[] _got = [];
    private StopReason _status;

    /// <summary>Is signalled when the call in hand is cancelled or the connection ends.</summary>
    public CancellationToken Cancelled => _call.Token;

    /// <summary>Takes frames until the input ends. FrameException when the other side breaks the protocol.</summary>
    public void Listen()
    {
        try
        {
            while (Frames.Read(input) is Frame frame)
                Take(frame);
        }
        catch (IOException)
        {
            // the pipe broke: the same as its end
        }
        finally
        {
            _calls.CompleteAdding();
            GiveUp(_call);
        }
    }

    /// <summary>The next CALL; null when there will be no more.</summary>
    public Frame? NextCall() => _calls.TryTake(out Frame call, Timeout.Infinite) ? call : null;

    /// <summary>Ends the call in hand with its RESULT.</summary>
    public void Answer(uint callId, ReadOnlySpan<byte> result)
    {
        lock (_gate)
            _callId = 0;            // before the RESULT: the next CALL may come right after it
        Frames.Write(output, FrameType.Result, callId, result);
    }

    public StopReason Read(ReadOnlySpan<Chunk> wanted, Span<ArraySegment<byte>> got)
    {
        uint callId, readId;
        lock (_gate)
        {
            if (_call.IsCancellationRequested)
                return StopReason.Cancelled;
            _wanted = wanted.ToArray();
            callId = _callId;
            readId = ++_readId;
        }
        try
        {
            Frames.Write(output, FrameType.Read, readId, Frames.EncodeRead(callId, wanted));
        }
        catch (IOException)
        {
            return StopReason.Channel;
        }
        lock (_gate)
        {
            while (_wanted is not null && !_call.IsCancellationRequested)
                Monitor.Wait(_gate);
            if (_wanted is not null)
            {
                _wanted = null;
                return StopReason.Cancelled;
            }
            _got.CopyTo(got);
            _got = [];
            return _status;
        }
    }

    private void Take(Frame frame)
    {
        switch (frame.Type)
        {
            case FrameType.Call:
                lock (_gate)
                {
                    if (frame.Id == 0 || _callId != 0)
                        throw new FrameException("a CALL came during another one, or without an id");
                    _callId = frame.Id;
                    _call = new CancellationTokenSource();
                }
                _calls.Add(frame);
                break;

            case FrameType.Data:
                lock (_gate)
                {
                    if (_wanted is null || frame.Id != _readId)
                        break;          // nobody waits for it any more
                    _got = new ArraySegment<byte>[_wanted.Length];
                    _status = Frames.DecodeData(frame.Payload, _wanted, _got);
                    _wanted = null;
                    Monitor.PulseAll(_gate);
                }
                break;

            case FrameType.Cancel:
                CancellationTokenSource call;
                lock (_gate)
                {
                    if (frame.Id != _callId)
                        break;          // that call has already ended
                    call = _call;
                }
                GiveUp(call);
                break;

            default:
                throw new FrameException($"a {frame.Type} frame is not for the helper");
        }
    }

    private void GiveUp(CancellationTokenSource call)
    {
        call.Cancel();
        lock (_gate)
            Monitor.PulseAll(_gate);
    }
}
