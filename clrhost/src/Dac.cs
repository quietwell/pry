using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Diagnostics.Runtime.Utilities;

namespace Pry.ClrHost;

/// <summary>Where a debugging DLL may come from.</summary>
/// <param name="Path">One file that pry names; may be empty.</param>
/// <param name="CacheFolder">Holds &lt;sha256&gt;/&lt;name&gt;.</param>
internal sealed record DacSources(string Path, bool AllowDownload, IReadOnlyList<string> Servers, string CacheFolder);

/// <summary>What a runtime needs its debugging DLL to be.</summary>
/// <param name="Name">What it is called in the runtime's own folder.</param>
/// <param name="Version">That of the runtime; 0.0 when the runtime does not say.</param>
/// <param name="Keys">What to ask a symbol server for, the likeliest first.</param>
internal sealed record WantedDac(string Name, Version Version, IReadOnlyList<DacKey> Keys)
{
    public static WantedDac For(ClrInfo info) => new(
        info.Flavor == ClrFlavor.Desktop ? "mscordacwks.dll" : "mscordaccore.dll",
        info.Version,
        info.DebuggingLibraries
            .Where(d => d.Kind == DebugLibraryKind.Dac && d.Platform == OSPlatform.Windows
                        && d.TargetArchitecture == RuntimeInformation.ProcessArchitecture
                        && d.IndexTimeStamp != 0 && d.IndexFileSize != 0 && Dac.IsName(d.FileName))
            .OrderByDescending(d => d.FileName.Contains('_'))       // the name with bitness and version in it
            .Select(d => new DacKey(d.FileName, d.IndexTimeStamp, d.IndexFileSize, d.ArchivedUnder == SymbolProperties.Self))
            .ToArray());
}

/// <param name="IsOwn">Timestamp and size are those of the DLL itself, not of the runtime.</param>
internal sealed record DacKey(string Name, int TimeStamp, int Size, bool IsOwn);

/// <summary>How long to wait for symbol servers. pry ends the call when its time is over, which may be earlier.</summary>
/// <param name="All">For all of them together.</param>
/// <param name="Silence">For one that sends nothing at all.</param>
/// <param name="Patience">For one before the next one is asked as well.</param>
internal sealed record DownloadLimits(TimeSpan All, TimeSpan Silence, TimeSpan Patience)
{
    /// <summary>
    /// In bytes per second. The files have 1.3 to 1.9 MB, and pry gives a call 55 s at most: one that sends more slowly never
    /// gets to the end.
    /// </summary>
    public int Rate { get; init; } = 24 << 10;
}

/// <summary>A debugging DLL that passed every check: our own copy, which nobody else can change.</summary>
internal sealed class DacFile(string path, string name, string origin, string sha256, FileStream lockOnIt) : IDisposable
{
    public string Path => path;

    public string Name => name;

    /// <summary>"config", "cache" or "symbol_server".</summary>
    public string Origin => origin;

    public string Sha256 => sha256;

    public void Dispose() => lockOnIt.Dispose();
}

/// <summary>
/// Finds the debugging DLL ("DAC") for a runtime. It is code that runs in this process, so it is loaded only if
/// it passes ClrMD's own check, a signature by Microsoft for exactly this purpose, and belongs to exactly this
/// build of the runtime. There is no way to turn either off.
/// <para>
/// Everything is checked on a private copy, held open so that it cannot change. ClrMD repeats the signature
/// check on a copy of its own when it loads the file.
/// </para>
/// </summary>
internal sealed partial class Dac(DacSources sources, string privateFolder, CancellationToken cancelled, DownloadLimits? limits = null)
{
    private const int MaxSize = 32 << 20;          // they are 1 to 2 MB
    private const int MaxCached = 1000;

    private static readonly HttpClient s_http = new(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = Timeout.InfiniteTimeSpan };

    private readonly DownloadLimits _limits = limits ?? new(TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(3));
    private readonly List<string> _reasons = [];

    /// <summary>A DLL for this runtime was there, but its signature is not good enough.</summary>
    public bool FoundUntrusted { get; private set; }

    /// <summary>Why nothing was found, for a person.</summary>
    public string Reason => string.Join("; ", _reasons);

    /// <summary>Not "mscordaccore_universal.dll": that one is another program with the same version.</summary>
    public static bool IsName(string name) =>
        DacName().IsMatch(name) && !name.Contains("universal", StringComparison.OrdinalIgnoreCase);

    /// <summary>The DLL, or null; then <see cref="FoundUntrusted"/> and <see cref="Reason"/> tell more.</summary>
    public DacFile? Find(WantedDac wanted) => FromPath(wanted) ?? FromCache(wanted) ?? FromServers(wanted);

    private DacFile? FromPath(WantedDac wanted)
    {
        if (sources.Path.Length == 0)
            return null;
        try
        {
            return Check(ReadFile(sources.Path), Path.GetFileName(sources.Path), "config", wanted);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _reasons.Add($"cannot read {Path.GetFileName(sources.Path)} (config): {Why(e)}");
            return null;
        }
    }

    /// <summary>What went wrong with a file, without its path: that names the user of this PC.</summary>
    private static string Why(Exception e) => e switch
    {
        FileNotFoundException or DirectoryNotFoundException => "it is not there",
        UnauthorizedAccessException => "access is denied",
        _ => e.GetType().Name,
    };

    private DacFile? FromCache(WantedDac wanted)
    {
        if (!Directory.Exists(sources.CacheFolder))
            return null;
        try
        {
            foreach (string folder in Directory.EnumerateDirectories(sources.CacheFolder).Take(MaxCached))
            {
                string hash = Path.GetFileName(folder);
                string? path = hash.Length == 64
                    ? Directory.EnumerateFiles(folder).FirstOrDefault(f => IsName(Path.GetFileName(f))) : null;
                if (path is null || !Belongs(path, wanted, out _))
                    continue;                      // for another runtime
                byte[] bytes = ReadFile(path);
                if (!Hash(bytes).Equals(hash, StringComparison.OrdinalIgnoreCase))
                {
                    _reasons.Add($"{Path.GetFileName(path)} in the cache is not the file that was put there");
                    continue;
                }
                if (Check(bytes, Path.GetFileName(path), "cache", wanted) is DacFile file)
                    return file;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _reasons.Add($"cannot use the cache: {Why(e)}");
        }
        return null;
    }

    private DacFile? FromServers(WantedDac wanted)
    {
        if (!sources.AllowDownload)
        {
            _reasons.Add("downloads are off (symbols.allow_download)");
            return null;
        }
        var waiting = new Queue<Request>();
        foreach (string server in sources.Servers)
        {
            if (!Uri.TryCreate(server.TrimEnd('/') + "/", UriKind.Absolute, out Uri? address) || !IsWeb(address))
                _reasons.Add($"{server} is not a web address");
            else if (wanted.Keys.Count != 0)
                waiting.Enqueue(new Request(server, address, wanted.Keys));
        }
        using var end = CancellationTokenSource.CreateLinkedTokenSource(cancelled);
        end.CancelAfter(_limits.All);
        var running = new List<Request>();
        try
        {
            return FirstGood(wanted, waiting, running, end.Token);
        }
        finally
        {
            end.Cancel();
            foreach (Request request in running)
                Wait(request);                      // nobody else looks at how they end
        }
    }

    /// <summary>
    /// Asks the servers in their order, but does not wait for one that is slow or says nothing: the next one is asked as
    /// well then, and the first good file counts. All are checked in the same way, so it does not matter who sends it.
    /// </summary>
    private DacFile? FirstGood(WantedDac wanted, Queue<Request> waiting, List<Request> running, CancellationToken end)
    {
        var sinceLast = Stopwatch.StartNew();
        while (!end.IsCancellationRequested && (waiting.Count != 0 || running.Count != 0))
        {
            TimeSpan rest = _limits.Patience - sinceLast.Elapsed;
            if (waiting.Count != 0 && (running.Count == 0 || rest <= TimeSpan.Zero))
            {
                Ask(waiting.Dequeue());
                sinceLast.Restart();
                continue;
            }
            int first = Task.WaitAny(running.Select(r => r.Answer).ToArray(), waiting.Count != 0 ? rest : Timeout.InfiniteTimeSpan);
            if (first < 0)
                continue;
            Request done = running[first];
            running.RemoveAt(first);
            if (!TryTake(done, end, out byte[]? bytes))
                continue;                           // it will not answer the next question either
            if (bytes is not null && Check(bytes, done.Key.Name, "symbol_server", wanted) is DacFile file)
            {
                Keep(bytes, file);
                return file;
            }
            if (done.MoveNext())
                Ask(done);
        }
        foreach (Request request in running)
            TryTake(request, end, out _);
        running.Clear();
        foreach (Request request in waiting)
            _reasons.Add($"{request.Server} was not asked: {(cancelled.IsCancellationRequested ? OutOfTime : "the others took too long")}");
        return null;

        void Ask(Request request)
        {
            request.Answer = Task.Run(() => Download(request, end), CancellationToken.None);
            running.Add(request);
        }
    }

    private const string OutOfTime = "the time of this call ran out; a larger timeout_s helps";

    /// <summary>One server, and what it is asked for.</summary>
    private sealed class Request(string server, Uri address, IReadOnlyList<DacKey> keys)
    {
        private int _index;

        public string Server => server;

        public DacKey Key => keys[_index];

        public Uri File => new(address, $"{Key.Name}/{(uint)Key.TimeStamp:X8}{(uint)Key.Size:x}/{Key.Name}");

        public Task<byte[]?> Answer { get; set; } = Task.FromResult<byte[]?>(null);

        /// <summary>How much of the file has come.</summary>
        public long Received { get; set; }

        public long? Size { get; set; }

        /// <summary>The next name under which a server may have the file.</summary>
        public bool MoveNext()
        {
            (Received, Size) = (0, null);
            return ++_index < keys.Count;
        }
    }

    private static bool IsWeb(Uri address) => address.Scheme is "https" or "http";

    private static void Wait(Request request)
    {
        try
        {
            request.Answer.Wait();
        }
        catch (AggregateException)
        {
            // TryTake says why
        }
    }

    /// <summary>False when the server is of no use. <paramref name="bytes"/> is null, too, when it does not have the file.</summary>
    private bool TryTake(Request request, CancellationToken end, out byte[]? bytes)
    {
        bytes = null;
        try
        {
            bytes = request.Answer.GetAwaiter().GetResult();
            if (bytes is null)
                _reasons.Add($"{request.Key.Name} is not on {request.Server}");
            return true;
        }
        catch (Exception e)
        {
            // Whatever a server does, there are other places to look. What it says is not repeated.
            Log.Write($"{request.Key.Name} from {request.Server}", e);
            _reasons.Add($"no {request.Key.Name} from {request.Server}: {WhyNoAnswer(e, request, end)}");
            return e is HttpRequestException { StatusCode: not null };
        }
    }

    /// <summary>Null when the server does not have it.</summary>
    private async Task<byte[]?> Download(Request request, CancellationToken end)
    {
        const int MaxRedirects = 5;
        Uri file = request.File;
        using var patience = CancellationTokenSource.CreateLinkedTokenSource(end);
        for (int i = 0; ; i++)
        {
            patience.CancelAfter(_limits.Silence);
            using HttpResponseMessage response = await s_http.GetAsync(file, HttpCompletionOption.ResponseHeadersRead, patience.Token);
            if (response.StatusCode == HttpStatusCode.NotFound)
                return null;
            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
            {
                // Followed by hand: only from the web to the web, and never from https to http.
                Uri? to = response.Headers.Location is Uri place ? new Uri(file, place) : null;
                if (i == MaxRedirects || to is null || !IsWeb(to) || (file.Scheme == "https" && to.Scheme != "https"))
                    throw new NoAnswerException("it sends us to a place where we do not go");
                file = to;
                continue;
            }
            if (!response.IsSuccessStatusCode)
                throw new HttpRequestException(null, null, response.StatusCode);
            request.Size = response.Content.Headers.ContentLength;
            using Stream body = await response.Content.ReadAsStreamAsync(patience.Token);
            using var bytes = new MemoryStream();
            var watch = Stopwatch.StartNew();
            byte[] piece = new byte[0x10000];
            for (int got; (got = await body.ReadAsync(piece, patience.Token)) > 0; patience.CancelAfter(_limits.Silence))
            {
                bytes.Write(piece, 0, got);
                if (bytes.Length > MaxSize)
                    throw new NoAnswerException("it is too large to be a debugging DLL");
                request.Received = bytes.Length;
                double seconds = watch.Elapsed.TotalSeconds;
                if (seconds > _limits.Silence.TotalSeconds && bytes.Length < seconds * _limits.Rate)
                    throw new NoAnswerException($"it sends only {bytes.Length / seconds / 1024:0} KB per second, which is too slow for any call");
            }
            return bytes.ToArray();
        }
    }

    private sealed class NoAnswerException(string why) : Exception(why);

    /// <summary>What went wrong with a server, in our words: the text of the exception may be one of the server.</summary>
    private string WhyNoAnswer(Exception e, Request request, CancellationToken end) => e switch
    {
        NoAnswerException => e.Message,
        HttpRequestException { StatusCode: HttpStatusCode code } => $"it answered with status {(int)code}",
        HttpRequestException web => web.HttpRequestError switch
        {
            HttpRequestError.NameResolutionError => "nobody knows its name",
            HttpRequestError.ConnectionError => "it cannot be reached",
            HttpRequestError.SecureConnectionError => "no secure connection to it",
            HttpRequestError.ProxyTunnelError => "the proxy does not let us through",
            HttpRequestError.InvalidResponse => "what it answered is no HTTP",
            _ => "the connection broke",
        },
        OperationCanceledException when cancelled.IsCancellationRequested =>
            (request.Received == 0 ? "it had not answered yet when " : $"it had sent {request.Received >> 10} KB{(request.Size is long size ? $" of {size >> 10}" : "")} when ") + OutOfTime,
        OperationCanceledException when end.IsCancellationRequested => "it took too long",
        OperationCanceledException => $"it said nothing for {_limits.Silence.TotalSeconds:0} s",
        IOException => "the connection broke",
        _ => "what it answered makes no sense",
    };

    /// <summary>The checks. Whatever comes back may be loaded; nothing else ever is.</summary>
    private DacFile? Check(byte[] bytes, string name, string origin, WantedDac wanted)
    {
        string folder = Directory.CreateDirectory(Path.Combine(privateFolder, Path.GetRandomFileName())).FullName;
        string copy = Path.Combine(folder, IsName(name) ? name : "dac.dll");
        File.WriteAllBytes(copy, bytes);
        var held = new FileStream(copy, FileMode.Open, FileAccess.Read, FileShare.Read);
        bool good = false;
        try
        {
            string hash = Convert.ToHexStringLower(SHA256.HashData(held));
            if (!IsTrusted(copy, out string flaw))
            {
                FoundUntrusted = true;
                _reasons.Add($"{name} ({origin}) is not signed by Microsoft as a debugging DLL: {flaw}");
                return null;
            }
            if (!Belongs(copy, wanted, out string mismatch))
            {
                _reasons.Add($"{name} ({origin}) is for another runtime: {mismatch}");
                return null;
            }
            good = true;
            return new DacFile(copy, name, origin, hash, held);
        }
        finally
        {
            if (!good)
                held.Dispose();
        }
    }

    private static bool IsTrusted(string path, out string flaw)
    {
        var said = new Log.Tracing();
        Trace.Listeners.Add(said);
        try
        {
            bool trusted = AuthenticodeUtil.VerifyDacDll(path, out IDisposable? held);
            held?.Dispose();
            flaw = said.Last;
            return trusted;
        }
        finally
        {
            Trace.Listeners.Remove(said);
        }
    }

    /// <summary>Whether a DLL has the bitness of this process and the version of the runtime.</summary>
    private static bool Belongs(string path, WantedDac wanted, out string mismatch)
    {
        PEHeaders headers;
        try
        {
            using FileStream file = File.OpenRead(path);
            headers = new PEHeaders(file);
        }
        catch (BadImageFormatException)
        {
            mismatch = "it is no DLL";
            return false;
        }
        Machine machine = RuntimeInformation.ProcessArchitecture == Architecture.X86 ? Machine.I386 : Machine.Amd64;
        if (headers.CoffHeader.Machine != machine)
        {
            mismatch = $"it is for {headers.CoffHeader.Machine}";
            return false;
        }
        if (wanted.Version.Major == 0)
        {
            // An early single-file program does not tell its version, only which DLL belongs to it.
            mismatch = "it is not the one that the runtime names";
            return wanted.Keys.Any(k => k.IsOwn && k.TimeStamp == headers.CoffHeader.TimeDateStamp
                                        && k.Size == headers.PEHeader?.SizeOfImage);
        }
        FileVersionInfo found = FileVersionInfo.GetVersionInfo(path);
        var version = new Version(found.FileMajorPart, found.FileMinorPart, found.FileBuildPart, found.FilePrivatePart);
        mismatch = $"it has version {version}, not {wanted.Version}";
        return version == wanted.Version;
    }

    /// <summary>Puts a checked download into the cache.</summary>
    private void Keep(byte[] bytes, DacFile file)
    {
        string part = Path.Combine(sources.CacheFolder, $"{Guid.NewGuid():N}.partial");
        try
        {
            string folder = Directory.CreateDirectory(Path.Combine(sources.CacheFolder, file.Sha256)).FullName;
            File.WriteAllBytes(part, bytes);
            File.Move(part, Path.Combine(folder, file.Name), overwrite: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Write($"cannot keep {file.Name} in the cache: {e.Message}");
        }
    }

    private static byte[] ReadFile(string path)
    {
        using FileStream file = File.OpenRead(path);
        if (file.Length > MaxSize)
            throw new IOException("it is too large to be a debugging DLL");
        byte[] bytes = new byte[file.Length];
        file.ReadExactly(bytes);
        return bytes;
    }

    private static string Hash(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    [GeneratedRegex(@"^mscordac(core|wks)[A-Za-z0-9_.]{0,80}\.dll\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DacName();
}
