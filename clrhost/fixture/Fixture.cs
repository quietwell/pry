// Test program for clr_manage: a .NET process whose contents are known.
//
// It prints one JSON line, the manifest, and then waits for lines on stdin.
// Every value in the manifest is read back from the running program, so the
// manifest is what a correct inspection has to find.
//
//   --widgets N      how many Pry.Fixture.Widget objects exist (1234)
//   --churn          one thread allocates and collects without pause
//   --hold SECONDS   keep running that long after stdin has ended
//   --manifest PATH  also write the manifest to a file
//
// Lines on stdin: an empty line ends the program, and so does the end of
// stdin; "compile" compiles a method that was never compiled before; "heat"
// calls it until the runtime has moved it to optimized code; "entries" asks
// reflection where some methods are to be called; "emit" makes objects of
// types that are made at run time; "wipe FILE PART" overwrites a part of the
// headers of a module in its own memory, as programs do that nobody shall save
// to disk. Each command is answered with one JSON line.
//
// One source for all variants, so it has to stay C# 5: that is what the
// compiler inside Windows accepts. scripts/build_clr_fixture.ps1 compiles it
// a second time with PAYLOAD defined; that small assembly is embedded in the
// program, which loads it from memory.
#if PAYLOAD

using System.Reflection;

[assembly: AssemblyVersion("3.1.4.0")]

namespace Pry.Fixture.Payload
{
    public static class Hidden
    {
        public static int Calls;

        public static int Compute(int seed)
        {
            Calls++;
            int total = 0;
            for (int i = 1; i <= seed; i++)
            {
                total += i * i;
            }
            return total;
        }
    }
}

#else

using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

#if !NET
[assembly: TargetFramework(".NETFramework,Version=v4.8")]
[assembly: AssemblyVersion("1.2.3.0")]
#endif

namespace Pry.Fixture
{
    // ---------------------------------------------------- known objects ----

    /// <summary>Counted by the heap tests. No more than the kept ones are ever made.</summary>
    public sealed class Widget
    {
        public int Id;
        public string Name;
    }

    public sealed class KnownException : Exception
    {
        public KnownException(string message) : base(message) { }
    }

    public enum Shade
    {
        Red = 1,
        Green = 2,
        Blue = 40
    }

    public struct Spot
    {
        public int X;
        public int Y;
        public string Label;
    }

    public class NodeBase
    {
        public int Value;
        protected string Origin;
    }

    /// <summary>Its Value hides the one of the base class.</summary>
    public sealed class Node : NodeBase
    {
        public new string Value;
        public Node Next;
        public Spot Corner;
        public string Title { get; set; }

        public Node(int baseValue, string value, string title, Node next)
        {
            base.Value = baseValue;
            Origin = "base of " + value;
            Value = value;
            Title = title;
            Next = next;
            Corner.X = baseValue;
            Corner.Y = -baseValue;
            Corner.Label = "corner of " + value;
        }
    }

    public sealed class Box<T>
    {
        public T Item;
        public T[] More;
    }

    /// <summary>Known texts: a literal, one built at run time, and one with characters
    /// outside ASCII and outside the 16-bit range.</summary>
    public static class Texts
    {
        public static string Literal;
        public static string Built;
        public static string NonAscii;
        public static string Empty;

        public static void Fill()
        {
            Literal = "pry fixture: a literal text";
            Built = new StringBuilder("pry fixture: built at ").Append("run time ").Append(2026).ToString();
            NonAscii = "Gr\u00fc\u00dfe, \u4e16\u754c \ud83d\ude80";
            Empty = "";
        }
    }

    /// <summary>One static field for every kind of value a reader must get right.</summary>
    public static class Known
    {
        public static bool Flag;
        public static byte Small;
        public static char Letter;
        public static int Number;
        public static long Big;
        public static ulong Unsigned;
        public static float Single;
        public static double Ratio;
        public static Shade Color;
        public static string Text;
        public static string NoText;
        public static Node NoNode;
        public static Spot Place;
        public static Spot[] Places;
        public static int[] Primes;
        public static string[] Names;
        public static Node Root;
        public static Box<int> IntBox;
        public static Box<string> TextBox;
        public static List<string> Items;
        public static string Caption { get; set; }

        public static void Fill()
        {
            Flag = true;
            Small = 200;
            Letter = '\u00e9';
            Number = -123456789;
            Big = 0x1122334455667788;
            Unsigned = 0xfffffffffffffffe;
            Single = 0.25f;
            Ratio = -1.5;
            Color = Shade.Blue;
            Text = "a static text";
            NoText = null;
            NoNode = null;
            Place = MakeSpot(3, 4, "place");
            Places = new Spot[] { MakeSpot(1, 2, "first"), MakeSpot(5, 6, null), MakeSpot(7, 8, "third") };
            Primes = new int[] { 2, 3, 5, 7, 11 };
            Names = new string[] { "anna", null, "carl" };
            Root = new Node(10, "root", "Root title", new Node(20, "child", null, null));
            IntBox = new Box<int>();
            IntBox.Item = 42;
            IntBox.More = new int[] { 43, 44 };
            TextBox = new Box<string>();
            TextBox.Item = "boxed text";
            Items = new List<string>();
            Items.Add("item 0");
            Items.Add("item 1");
            Items.Add("item 2");
            Caption = "text of an auto-property";
        }

        private static Spot MakeSpot(int x, int y, string label)
        {
            Spot spot;
            spot.X = x;
            spot.Y = y;
            spot.Label = label;
            return spot;
        }
    }

    // ---------------------------------------------------- code addresses ----

    /// <summary>What reflection gives as the address of a method: mostly not that of its code, but
    /// of a small piece of code that leads there. Those of classes whose objects can live in
    /// another application domain are of a kind of their own.</summary>
    internal static class Entries
    {
        private static readonly Type[] Of = { typeof(DirectoryInfo), typeof(Stream), typeof(string), typeof(Entries) };

        public static Obj List(string command)
        {
            const BindingFlags Own = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance
                                     | BindingFlags.DeclaredOnly;
            List<object> found = new List<object>();
            foreach (Type type in Of)
            {
                foreach (MethodInfo method in type.GetMethods(Own))
                {
                    MethodImplAttributes how = method.GetMethodImplementationFlags();
                    if (method.IsAbstract || method.ContainsGenericParameters || (method.Attributes & MethodAttributes.PinvokeImpl) != 0
                        || (how & (MethodImplAttributes.InternalCall | MethodImplAttributes.Runtime)) != 0)
                    {
                        continue;
                    }
                    found.Add(new Obj
                    {
                        { "type", type.FullName },
                        { "token", "0x" + method.MetadataToken.ToString("x8", CultureInfo.InvariantCulture) },
                        { "address", Hex(method.MethodHandle.GetFunctionPointer()) }
                    });
                }
            }
            return new Obj { { "ok", true }, { "command", command }, { "entries", found } };
        }

        public static string Hex(IntPtr address)
        {
            ulong value = IntPtr.Size == 4 ? unchecked((uint)address.ToInt64()) : unchecked((ulong)address.ToInt64());
            return "0x" + value.ToString("x", CultureInfo.InvariantCulture);
        }
    }

    /// <summary>Objects of generic types that are made at run time.</summary>
    internal static class Emitted
    {
        private static readonly List<object> Kept = new List<object>();

        public static Obj Make(string command)
        {
            AssemblyBuilder assembly = AssemblyBuilder.DefineDynamicAssembly(new AssemblyName("Pry.Fixture.Emitted"), AssemblyBuilderAccess.Run);
            ModuleBuilder module = assembly.DefineDynamicModule("Pry.Fixture.Emitted");
            TypeBuilder outer = module.DefineType("Made.Box`1", TypeAttributes.Public);
            outer.DefineGenericParameters("T");
            outer.DefineDefaultConstructor(MethodAttributes.Public);
            TypeBuilder inner = outer.DefineNestedType("Lid`1", TypeAttributes.NestedPublic);
            inner.DefineGenericParameters("T", "U");
            inner.DefineDefaultConstructor(MethodAttributes.Public);
            Type box = outer.CreateType();
            Type lid = inner.CreateType();

            Obj counts = new Obj();
            Add(counts, 3, box.MakeGenericType(typeof(int)), "Made.Box<System.Int32>");
            Add(counts, 5, box.MakeGenericType(typeof(string)), "Made.Box<System.String>");
            Add(counts, 7, box.MakeGenericType(typeof(long[,])), "Made.Box<System.Int64[,]>");
            Add(counts, 11, lid.MakeGenericType(typeof(int), box.MakeGenericType(typeof(byte[]))), "Made.Box<System.Int32>+Lid<Made.Box<System.Byte[]>>");
            Add(counts, 13, typeof(List<>).MakeGenericType(box.MakeGenericType(typeof(int))), "System.Collections.Generic.List<Made.Box<System.Int32>>");
            Kept.Add(Array.CreateInstance(box.MakeGenericType(typeof(int)), 2, 2));
            counts.Add("Made.Box<System.Int32>[,]", 1);
            return new Obj { { "ok", true }, { "command", command }, { "counts", counts } };
        }

        private static void Add(Obj counts, int count, Type type, string name)
        {
            for (int i = 0; i < count; i++)
            {
                Kept.Add(Activator.CreateInstance(type));
            }
            counts.Add(name, count);
        }
    }

    /// <summary>What protectors do to the headers of a module, so that a copy of the memory is no program.</summary>
    internal static class OwnImage
    {
        private const uint ReadWrite = 4;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr GetModuleHandleW(string name);

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool VirtualProtect(IntPtr address, IntPtr size, uint protection, out uint before);

        public static Obj Wipe(string command)
        {
            string[] words = command.Split(' ');
            IntPtr image = words.Length == 3 ? GetModuleHandleW(words[1]) : IntPtr.Zero;
            if (image == IntPtr.Zero)
            {
                return new Obj { { "ok", false }, { "command", command }, { "error", "no such module" } };
            }
            int pe = Marshal.ReadInt32(image, 0x3C);
            int directories = pe + 24 + (Marshal.ReadInt16(image, pe + 24) == 0x20B ? 112 : 96);
            int cor = Marshal.ReadInt32(image, directories + 14 * 8);
            int native = cor == 0 ? 0 : Marshal.ReadInt32(image, cor + 64);
            switch (words[2])
            {
                case "page":
                    Clear(image, 0, 0x1000);
                    break;
                case "dos":
                    Clear(image, 0, 64);
                    break;
                case "pe":
                    Clear(image, pe, 4);
                    break;
                case "directory":
                    Clear(image, directories + 14 * 8, 8);
                    break;
                case "cor":
                    Clear(image, cor, 72);
                    break;
                case "native":
                    Clear(image, cor + 64, 8);
                    break;
                case "signature":
                    Clear(image, native, 4);
                    break;
                case "tables":
                    Clear(image, native + 12, 4);      // how many there are
                    break;
                default:
                    return new Obj { { "ok", false }, { "command", command }, { "error", "no such part" } };
            }
            return new Obj { { "ok", true }, { "command", command }, { "base", Entries.Hex(image) } };
        }

        private static void Clear(IntPtr image, int offset, int size)
        {
            IntPtr at = new IntPtr(image.ToInt64() + offset);
            uint before;
            if (!VirtualProtect(at, new IntPtr(size), ReadWrite, out before))
            {
                throw new InvalidOperationException("the page cannot be changed");
            }
            Marshal.Copy(new byte[size], 0, at, size);
            VirtualProtect(at, new IntPtr(size), before, out before);
        }
    }

    /// <summary>Where the code of a running method lies. Reflection does not say it, so
    /// the return addresses are taken from the stack.</summary>
    internal static class CodeAddress
    {
        private const MethodImplOptions Fixed = MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization;
        private const int Depth = 4;
        private static int callerIndex = -1;

        [DllImport("kernel32.dll")]
        private static extern void RtlCaptureContext(IntPtr context);

        [DllImport("kernel32.dll")]
        private static extern IntPtr RtlLookupFunctionEntry(IntPtr pc, out IntPtr imageBase, IntPtr history);

        [DllImport("kernel32.dll")]
        private static extern IntPtr RtlVirtualUnwind(uint handlerType, IntPtr imageBase, IntPtr pc, IntPtr entry,
            IntPtr context, out IntPtr handlerData, out IntPtr frame, IntPtr pointers);

        /// <summary>The frames between here and the caller are always the same: these two
        /// methods are never optimized, so they never change their shape. There are two
        /// because on x86 Windows may leave out the frame of the method that asks.</summary>
        [MethodImpl(Fixed)]
        public static long[] Capture()
        {
            long[] trace = Walk();
            return trace;
        }

        [MethodImpl(Fixed)]
        private static long[] Walk()
        {
            long[] trace = new long[Depth];
            IntPtr context = Marshal.AllocHGlobal(2048);      // a CONTEXT, aligned to 16 bytes on x64
            RtlCaptureContext(context);
            if (IntPtr.Size == 8)
            {
                const int Rsp = 0x98, Rip = 0xf8;
                for (int i = 0; i < Depth; i++)
                {
                    IntPtr pc = Marshal.ReadIntPtr(context, Rip);
                    IntPtr imageBase, handlerData, frame;
                    IntPtr entry = RtlLookupFunctionEntry(pc, out imageBase, IntPtr.Zero);
                    if (entry != IntPtr.Zero)
                    {
                        RtlVirtualUnwind(0, imageBase, pc, entry, context, out handlerData, out frame, IntPtr.Zero);
                    }
                    else
                    {
                        long stack = Marshal.ReadInt64(context, Rsp);
                        Marshal.WriteInt64(context, Rip, Marshal.ReadInt64(new IntPtr(stack)));
                        Marshal.WriteInt64(context, Rsp, stack + 8);
                    }
                    trace[i] = Marshal.ReadInt64(context, Rip);
                }
            }
            else
            {
                const int Ebp = 0xb4;
                long frame = (uint)Marshal.ReadInt32(context, Ebp);
                for (int i = 0; i < Depth && frame != 0; i++)
                {
                    trace[i] = (uint)Marshal.ReadInt32(new IntPtr((int)frame), 4);
                    long next = (uint)Marshal.ReadInt32(new IntPtr((int)frame));
                    frame = next > frame && next - frame < 0x10000 ? next : 0;
                }
            }
            Marshal.FreeHGlobal(context);
            return trace;
        }

        /// <summary>The address in the method that called Capture.</summary>
        public static long OfCaller(long[] trace)
        {
            return trace[callerIndex];
        }

        /// <summary>Finds the caller's place in a trace: it is the first one that differs
        /// between two callers, and it does not depend on who called the caller.</summary>
        [MethodImpl(Fixed)]
        public static void Calibrate()
        {
            CallerA();
            long[] a = CallerA();
            long[] again = CallerA();
            long[] b = CallerB();
            int i = 0;
            while (i < Depth - 1 && a[i] == b[i])
            {
                i++;
            }
            if (a[i] == b[i] || a[i] != again[i] || a[i] == 0 || b[i] == 0)
            {
                throw new InvalidOperationException("the stack does not show who called: "
                    + Json.Hex(a[i]) + " " + Json.Hex(again[i]) + " " + Json.Hex(b[i]));
            }
            callerIndex = i;
        }

        [MethodImpl(Fixed)]
        private static long[] CallerA()
        {
            long[] trace = Capture();
            return trace;
        }

        [MethodImpl(Fixed)]
        private static long[] CallerB()
        {
            long[] trace = Capture();
            return trace;
        }
    }

    // ---------------------------------------------------- parked threads ----

    /// <summary>A thread that waits in a known method, below known callers.</summary>
    public sealed class Parked
    {
        [DllImport("kernel32.dll")]
        internal static extern uint GetCurrentThreadId();

        public string Name;
        public Func<Parked, int> Body;
        public string[] Frames;        // of this program, innermost first
        public int ManagedId;
        public long OsTid;
        public long Address;
        public Exception Caught;
        public Thread Thread;
        private readonly ManualResetEvent arrived = new ManualResetEvent(false);

        public Parked(string name, Func<Parked, int> body, params string[] frames)
        {
            Name = name;
            Body = body;
            Frames = frames;
            Thread = new Thread(Run);
            Thread.Name = "pry-" + name;
            Thread.IsBackground = true;
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public void Run()
        {
            int result = Body(this);
            GC.KeepAlive(result);
        }

        /// <summary>Called by the method the thread is about to wait in.</summary>
        public void Arrive(long[] trace)
        {
            Address = CodeAddress.OfCaller(trace);
            ManagedId = Thread.CurrentThread.ManagedThreadId;
            OsTid = GetCurrentThreadId();
            arrived.Set();
        }

        public void WaitUntilParked()
        {
            DateTime limit = DateTime.UtcNow.AddSeconds(30);
            bool ready = arrived.WaitOne(30000);
            while (ready && (Thread.ThreadState & ThreadState.WaitSleepJoin) == 0)
            {
                ready = DateTime.UtcNow < limit;
                Thread.Sleep(1);
            }
            if (!ready)
            {
                throw new InvalidOperationException("thread " + Name + " did not reach its place");
            }
        }

        public Obj Describe()
        {
            Obj exception = null;
            if (Caught != null)
            {
                exception = new Obj { { "type", Describer.NameOf(Caught.GetType()) }, { "message", Caught.Message } };
            }
            return new Obj
            {
                { "name", Name }, { "managed_id", ManagedId }, { "os_tid", OsTid }, { "method", Frames[0] },
                { "code_address", Json.Hex(Address) }, { "frames", Frames }, { "exception", exception }
            };
        }
    }

    /// <summary>The methods the threads wait in. Never inlined and never optimized, and
    /// each does something after its call, so no frame can disappear.</summary>
    public static class Parking
    {
        public const string DynamicName = "PryFixtureDynamic";
        public const string ExceptionText = "pry fixture: known exception";
        private const MethodImplOptions Fixed = MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization;
        internal static readonly ManualResetEvent Gate = new ManualResetEvent(false);
        private static Func<Parked, int> dynamicMethod;

        public static List<Parked> Start()
        {
            const string Here = "Pry.Fixture.Parking.";
            const string Run = "Pry.Fixture.Parked.Run";
            dynamicMethod = MakeDynamic();
            List<Parked> all = new List<Parked>();
            all.Add(new Parked("plain", CallPlain, Here + "ParkPlain", Here + "CallPlain", Run));
            all.Add(new Parked("caught", ParkInCatch, Here + "ParkInCatch", Run));
            all.Add(new Parked("dynamic", CallDynamic, Here + "ParkInsideDynamic", DynamicName, Here + "CallDynamic", Run));
            foreach (Parked parked in all)
            {
                parked.Thread.Start();
            }
            foreach (Parked parked in all)
            {
                parked.WaitUntilParked();
            }
            return all;
        }

        [MethodImpl(Fixed)]
        public static int CallPlain(Parked me)
        {
            int result = ParkPlain(me);
            return result + 1;
        }

        [MethodImpl(Fixed)]
        public static int ParkPlain(Parked me)
        {
            me.Arrive(CodeAddress.Capture());
            Gate.WaitOne();
            return me.ManagedId;
        }

        /// <summary>Waits inside the handler: .NET 10 forgets an exception when its
        /// handler has ended, .NET Framework remembers the last one.</summary>
        [MethodImpl(Fixed)]
        public static int ParkInCatch(Parked me)
        {
            try
            {
                ThrowKnown();
            }
            catch (KnownException error)
            {
                me.Caught = error;
                me.Arrive(CodeAddress.Capture());
                Gate.WaitOne();
            }
            return me.ManagedId;
        }

        [MethodImpl(Fixed)]
        private static void ThrowKnown()
        {
            throw new KnownException(ExceptionText);
        }

        [MethodImpl(Fixed)]
        public static int CallDynamic(Parked me)
        {
            int result = dynamicMethod(me);
            return result + 1;
        }

        [MethodImpl(Fixed)]
        public static int ParkInsideDynamic(Parked me)
        {
            me.Arrive(CodeAddress.Capture());
            Gate.WaitOne();
            return me.ManagedId;
        }

        private static Func<Parked, int> MakeDynamic()
        {
            DynamicMethod method = new DynamicMethod(
                DynamicName, typeof(int), new Type[] { typeof(Parked) }, typeof(Parking).Module, true);
            ILGenerator il = method.GetILGenerator();
            il.Emit(OpCodes.Ldarg_0);
            il.Emit(OpCodes.Call, typeof(Parking).GetMethod("ParkInsideDynamic"));
            il.Emit(OpCodes.Ldc_I4_1);
            il.Emit(OpCodes.Add);
            il.Emit(OpCodes.Ret);
            return (Func<Parked, int>)method.CreateDelegate(typeof(Func<Parked, int>));
        }
    }

    // ---------------------------------------------------- compile on request ----

    public static class OnDemand
    {
        /// <summary>Not compiled until a command asks for it.</summary>
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static int CompiledOnRequest(int seed, long[] address)
        {
            int result;
            try
            {
                result = checked(seed * 3 + 7);
            }
            catch (OverflowException)
            {
                result = -1;
            }
            address[0] = CodeAddress.OfCaller(CodeAddress.Capture());
            return result;
        }

        /// <summary>Takes the same way as the real one, before the manifest is printed, so
        /// that a command compiles the one method and nothing else.</summary>
        [MethodImpl(MethodImplOptions.NoInlining)]
        public static int Rehearsal(int seed, long[] address)
        {
            address[0] = CodeAddress.OfCaller(CodeAddress.Capture());
            return seed;
        }

        public static Obj Compile(string command, Func<int, long[], int> method)
        {
            long[] address = new long[1];
            int result = method(5, address);
            return new Obj
            {
                { "ok", true }, { "command", command }, { "method", NameOf(method) },
                { "result", result }, { "code_address", Json.Hex(address[0]) }
            };
        }

        /// <summary>.NET compiles a method again when it is called often. It counts as done
        /// when the code has moved and then stayed in its place for a second.</summary>
        public static Obj Heat(string command, Func<int, long[], int> method, int patienceMs)
        {
            long[] address = new long[1];
            method(5, address);
            long first = address[0];
            long last = first;
            int calls = 1;
            int moves = 0;
            DateTime changed = DateTime.UtcNow;
            while ((DateTime.UtcNow - changed).TotalMilliseconds < (moves > 0 ? 1000 : patienceMs) && calls < 100000)
            {
                for (int i = 0; i < 50; i++)
                {
                    method(5, address);
                    calls++;
                    if (address[0] != last)
                    {
                        last = address[0];
                        changed = DateTime.UtcNow;
                        moves++;
                    }
                }
                Thread.Sleep(10);
            }
            return new Obj
            {
                { "ok", true }, { "command", command }, { "method", NameOf(method) }, { "moved", last != first },
                { "previous_address", Json.Hex(first) }, { "code_address", Json.Hex(last) }, { "calls", calls }
            };
        }

        private static string NameOf(Func<int, long[], int> method)
        {
            return Describer.NameOf(method.Method.DeclaringType) + "." + method.Method.Name;
        }
    }

    // ---------------------------------------------------- churn ----

    /// <summary>Replaced all the time by an equal one: a known value at a new address.</summary>
    public sealed class Restless
    {
        public int Number;
        public string Text;
    }

    public sealed class Garbage
    {
        public Garbage Previous;
        public byte[] Data;
    }

    public static class Churn
    {
        public static Restless Current;
        public static long Rounds;
        private static volatile bool stop;
        private static Thread thread;
        private static long osTid;

        public static void Start()
        {
            thread = new Thread(Run);
            thread.Name = "pry-churn";
            thread.IsBackground = true;
            thread.Start();
            while (Interlocked.Read(ref Rounds) < 3)
            {
                Thread.Sleep(1);
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public static void Run()
        {
            osTid = Parked.GetCurrentThreadId();
            Garbage[] ring = new Garbage[512];
            int step = 0;
            while (!stop)
            {
                for (int i = 0; i < 2000; i++)
                {
                    step++;
                    Garbage made = new Garbage();
                    made.Data = new byte[step % 300];
                    if (step % 7 == 0)
                    {
                        made.Previous = new Garbage();
                    }
                    ring[(step * 37 & 0x7fffffff) % ring.Length] = made;
                }
                Restless next = new Restless();
                next.Number = 77;
                next.Text = new string('r', 3) + "-restless";
                Current = next;
                long round = Interlocked.Increment(ref Rounds);
                GC.Collect(round % 8 == 0 ? 2 : 0);
            }
        }

        public static void Stop()
        {
            stop = true;
            if (thread != null)
            {
                thread.Join(10000);
            }
        }

        public static Obj Describe()
        {
            if (thread == null)
            {
                return null;
            }
            return new Obj
            {
                { "managed_id", thread.ManagedThreadId }, { "os_tid", osTid }, { "method", "Pry.Fixture.Churn.Run" },
                { "static", Describer.Field(typeof(Churn).GetField("Current"), null, 0) }
            };
        }
    }

    // ---------------------------------------------------- WinForms ----

#if WINFORMS
    /// <summary>Two text boxes. WinForms hands the text of a box to Windows as soon as the
    /// box has a window, and then keeps no copy of its own; a box that was never visible
    /// still has the text in a field.</summary>
    public sealed class FixtureForm : System.Windows.Forms.Form
    {
        public System.Windows.Forms.TextBox Box;
        public System.Windows.Forms.TextBox HiddenBox;

        public FixtureForm()
        {
            // out of sight: tests must not disturb whoever uses this PC
            Name = "pryForm";
            Text = "pry fixture form";
            ShowInTaskbar = false;
            FormBorderStyle = System.Windows.Forms.FormBorderStyle.FixedToolWindow;
            StartPosition = System.Windows.Forms.FormStartPosition.Manual;
            Location = new System.Drawing.Point(-32000, -32000);
            Box = MakeBox("pryTextBox", Desktop.BoxText);
            HiddenBox = MakeBox("pryHiddenBox", Desktop.HiddenBoxText);
            HiddenBox.Visible = false;
            Controls.Add(Box);
            Controls.Add(HiddenBox);
            Pressed.Button = new System.Windows.Forms.Button();
            Pressed.Button.Name = "pryButton";
            Pressed.Button.Click += OnPressed;
            Controls.Add(Pressed.Button);
        }

        /// <summary>Runs for the first time when a test presses the button, and so does what it calls.</summary>
        private void OnPressed(object sender, EventArgs e)
        {
            Pressed.Times = Pressed.Count(Pressed.Times);
        }

        protected override bool ShowWithoutActivation
        {
            get { return true; }
        }

        private static System.Windows.Forms.TextBox MakeBox(string name, string text)
        {
            System.Windows.Forms.TextBox box = new System.Windows.Forms.TextBox();
            box.Name = name;
            box.Text = text;
            return box;
        }
    }

    public static class Pressed
    {
        public static System.Windows.Forms.Button Button;
        public static int Times;

        [MethodImpl(MethodImplOptions.NoInlining)]
        public static int Count(int before)
        {
            return before + 1;
        }
    }

    /// <summary>A control that has fields with the names that WinForms uses for its own.</summary>
    public sealed class OwnNames : System.Windows.Forms.Panel
    {
        public string _text = "not the text of the control";
        public string text = "not this one, too";
        public int window = 5;
        public string _window = "no window";

        public OwnNames(string shown)
        {
            Text = shown;
        }
    }

    public static class Desktop
    {
        public const string OwnText = "text of the control with names of its own";
        public static OwnNames Own;
        public static OwnNames OwnHidden;
        public const string BoxText = "known text of the pry text box";
        public const string HiddenBoxText = "known text of the hidden pry text box";
        public static FixtureForm Form;
        private static readonly ManualResetEvent Shown = new ManualResetEvent(false);
        private static Thread thread;
        private static long osTid;
        private static Obj description;

        public static void Start()
        {
            thread = new Thread(Run);
            thread.Name = "pry-ui";
            thread.IsBackground = true;
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            if (!Shown.WaitOne(60000))
            {
                throw new InvalidOperationException("the form did not appear");
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public static void Run()
        {
            osTid = Parked.GetCurrentThreadId();
            Form = new FixtureForm();
            Own = new OwnNames(OwnText);
            Form.Controls.Add(Own);
            OwnHidden = new OwnNames(OwnText);
            Form.Shown += OnShown;
            System.Windows.Forms.Application.Run(Form);
            GC.KeepAlive(Form);
        }

        public static void Stop()
        {
            Form.BeginInvoke(new System.Windows.Forms.MethodInvoker(Form.Close));
            thread.Join(5000);
        }

        public static Obj Describe()
        {
            return description;
        }

        /// <summary>On the thread of the form, the only one that may ask it for handles.</summary>
        private static void OnShown(object sender, EventArgs e)
        {
            description = new Obj
            {
                { "managed_id", Thread.CurrentThread.ManagedThreadId }, { "os_tid", osTid },
                { "method", "Pry.Fixture.Desktop.Run" },
                { "form", new Obj { { "type", Describer.NameOf(Form.GetType()) }, { "name", Form.Name }, { "text", Form.Text } } },
                { "text_boxes", new Obj[] { DescribeBox(Form.Box, BoxText, "Box"), DescribeBox(Form.HiddenBox, HiddenBoxText, "HiddenBox") } },
                { "button", new Obj { { "name", Pressed.Button.Name }, { "hwnd", Json.Hex(Pressed.Button.Handle.ToInt64()) },
                    { "runs", new string[] { "Pry.Fixture.FixtureForm.OnPressed", "Pry.Fixture.Pressed.Count" } } } }
            };
            Shown.Set();
        }

        private static Obj DescribeBox(System.Windows.Forms.TextBox box, string text, string field)
        {
            // the field that may hold the text is named differently in the two runtimes
            Type control = typeof(System.Windows.Forms.Control);
            const BindingFlags Hidden = BindingFlags.Instance | BindingFlags.NonPublic;
            FieldInfo textField = control.GetField("_text", Hidden);
            if (textField == null)
            {
                textField = control.GetField("text", Hidden);
            }
            return new Obj
            {
                { "type", Describer.NameOf(box.GetType()) }, { "name", box.Name },
                { "path", "Pry.Fixture.Desktop.Form." + field }, { "text", text },
                { "text_field", Describer.Field(textField, box, 0) },
                { "hwnd", box.IsHandleCreated ? Json.Hex(box.Handle.ToInt64()) : null }
            };
        }
    }
#endif

    // ---------------------------------------------------- manifest ----

    /// <summary>A JSON object that keeps its order.</summary>
    public sealed class Obj : List<KeyValuePair<string, object>>
    {
        public void Add(string key, object value)
        {
            Add(new KeyValuePair<string, object>(key, value));
        }
    }

    internal static class Json
    {
        public static string Hex(long address)
        {
            return "0x" + address.ToString("x", CultureInfo.InvariantCulture);
        }

        public static string Write(object value)
        {
            StringBuilder to = new StringBuilder();
            Write(to, value);
            return to.ToString();
        }

        private static void Write(StringBuilder to, object value)
        {
            if (value == null)
            {
                to.Append("null");
            }
            else if (value is string)
            {
                WriteText(to, (string)value);
            }
            else if (value is bool)
            {
                to.Append((bool)value ? "true" : "false");
            }
            else if (value is float || value is double)
            {
                to.Append(Convert.ToDouble(value, CultureInfo.InvariantCulture).ToString("R", CultureInfo.InvariantCulture));
            }
            else if (value is Obj)
            {
                string separator = "{";
                foreach (KeyValuePair<string, object> pair in (Obj)value)
                {
                    to.Append(separator);
                    WriteText(to, pair.Key);
                    to.Append(':');
                    Write(to, pair.Value);
                    separator = ",";
                }
                to.Append(separator == "{" ? "{}" : "}");
            }
            else if (value is IEnumerable)
            {
                string separator = "[";
                foreach (object item in (IEnumerable)value)
                {
                    to.Append(separator);
                    Write(to, item);
                    separator = ",";
                }
                to.Append(separator == "[" ? "[]" : "]");
            }
            else
            {
                to.Append(Convert.ToString(value, CultureInfo.InvariantCulture));
            }
        }

        /// <summary>ASCII only, so no code page can change it on the way.</summary>
        private static void WriteText(StringBuilder to, string text)
        {
            to.Append('"');
            foreach (char c in text)
            {
                if (c == '"' || c == '\\')
                {
                    to.Append('\\').Append(c);
                }
                else if (c < ' ' || c > '~')
                {
                    to.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                }
                else
                {
                    to.Append(c);
                }
            }
            to.Append('"');
        }
    }

    /// <summary>Turns fields of the running program into manifest entries.</summary>
    internal static class Describer
    {
        private const int MaxDepth = 6;

        /// <summary>Generic types as ClrMD writes them: Box&lt;System.Int32&gt;.</summary>
        public static string NameOf(Type type)
        {
            if (type.IsArray)
            {
                return NameOf(type.GetElementType()) + "[" + new string(',', type.GetArrayRank() - 1) + "]";
            }
            if (!type.IsGenericType)
            {
                return type.FullName;
            }
            string name = type.GetGenericTypeDefinition().FullName;
            List<string> arguments = new List<string>();
            foreach (Type argument in type.GetGenericArguments())
            {
                arguments.Add(NameOf(argument));
            }
            return name.Substring(0, name.IndexOf('`')) + "<" + string.Join(", ", arguments.ToArray()) + ">";
        }

        public static List<Obj> Statics(Type owner)
        {
            List<Obj> all = new List<Obj>();
            const BindingFlags Own = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
            foreach (FieldInfo field in owner.GetFields(Own))
            {
                if (!field.IsLiteral)
                {
                    all.Add(Field(field, null, 0));
                }
            }
            return all;
        }

        public static Obj Field(FieldInfo field, object owner, int depth)
        {
            Obj entry = new Obj { { "declaring_type", NameOf(field.DeclaringType) }, { "name", field.Name } };
            int end = field.Name.IndexOf(">k__BackingField", StringComparison.Ordinal);
            if (end > 0)
            {
                entry.Add("auto_property", field.Name.Substring(1, end - 1));
            }
            entry.Add("field_type", NameOf(field.FieldType));
            entry.AddRange(Value(field.GetValue(owner), field.FieldType, depth));
            return entry;
        }

        private static Obj Value(object value, Type declared, int depth)
        {
            Type type = value == null ? declared : value.GetType();
            Obj entry = new Obj { { "type", NameOf(type) } };
            if (value == null)
            {
                entry.Add("kind", "null");
                entry.Add("value", null);
            }
            else if (value is string)
            {
                entry.Add("kind", "string");
                entry.Add("value", value);
            }
            else if (type.IsEnum)
            {
                entry.Add("kind", "enum");
                entry.Add("value", Convert.ToInt64(value, CultureInfo.InvariantCulture));
                entry.Add("label", value.ToString());
            }
            else if (value is char)
            {
                entry.Add("kind", "char");
                entry.Add("value", value.ToString());
            }
            else if (type.IsPrimitive)
            {
                entry.Add("kind", "primitive");
                entry.Add("value", value);
            }
            else if (depth >= MaxDepth)
            {
                throw new InvalidOperationException("the known objects are nested too deeply at " + type);
            }
            else if (type.IsArray)
            {
                List<Obj> items = new List<Obj>();
                foreach (object item in (Array)value)
                {
                    items.Add(Value(item, type.GetElementType(), depth + 1));
                }
                entry.Add("kind", "array");
                entry.Add("length", ((Array)value).Length);
                entry.Add("items", items);
            }
            else
            {
                List<Obj> fields = new List<Obj>();
                const BindingFlags Own = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
                for (Type level = type; level != null; level = level.BaseType)
                {
                    foreach (FieldInfo field in level.GetFields(Own))
                    {
                        fields.Add(Field(field, value, depth + 1));
                    }
                }
                entry.Add("kind", type.IsValueType ? "struct" : "object");
                entry.Add("fields", fields);
            }
            return entry;
        }
    }

    // ---------------------------------------------------- program ----

    public static class Program
    {
        private const MethodImplOptions Fixed = MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization;
        public static Widget[] Widgets;
        private static Assembly payload;

        [DllImport("kernel32.dll")]
        private static extern uint SetErrorMode(uint mode);

        [MethodImpl(Fixed)]
        private static int Main(string[] args)
        {
            SetErrorMode(0x8003);      // no error window, whatever happens
            try
            {
                int code = Run(args);
                return code;
            }
            catch (Exception error)
            {
                try
                {
                    Say(Json.Write(new Obj { { "ok", false }, { "error", error.ToString() } }));
                }
                catch (IOException)
                {
                    // nobody listens any more
                }
                return 1;
            }
        }

        [MethodImpl(Fixed)]
        private static int Run(string[] args)
        {
            int widgets = 1234;
            int holdSeconds = 0;
            bool churn = false;
            string manifestPath = null;
            for (int i = 0; i < args.Length; i++)
            {
                bool more = i + 1 < args.Length;
                if (args[i] == "--churn")
                {
                    churn = true;
                }
                else if (args[i] == "--widgets" && more)
                {
                    widgets = int.Parse(args[++i], CultureInfo.InvariantCulture);
                }
                else if (args[i] == "--hold" && more)
                {
                    holdSeconds = int.Parse(args[++i], CultureInfo.InvariantCulture);
                }
                else if (args[i] == "--manifest" && more)
                {
                    manifestPath = args[++i];
                }
                else
                {
                    throw new ArgumentException("unknown argument: " + args[i]);
                }
            }

            Widgets = new Widget[widgets];
            for (int i = 0; i < widgets; i++)
            {
                Widget widget = new Widget();
                widget.Id = i;
                widget.Name = "widget-" + i.ToString(CultureInfo.InvariantCulture);
                Widgets[i] = widget;
            }
            Texts.Fill();
            Known.Fill();
            Obj memoryAssembly = LoadPayload();
            CodeAddress.Calibrate();
            List<Parked> parked = Parking.Start();
            Obj desktop = null;
#if WINFORMS
            Desktop.Start();
            desktop = Desktop.Describe();
#endif
            if (churn)
            {
                Churn.Start();
            }

            List<Obj> threads = new List<Obj>();
            foreach (Parked one in parked)
            {
                threads.Add(one.Describe());
            }
            bool framework = IsFramework();
            Obj manifest = new Obj
            {
                { "pid", System.Diagnostics.Process.GetCurrentProcess().Id },
                { "runtime", framework ? "framework" : "core" },
                { "runtime_version", Environment.Version.ToString() },
                { "arch", IntPtr.Size == 8 ? "x64" : "x86" },
                { "module", typeof(Program).Module.ScopeName },
                { "widgets", Widgets.Length },
                { "strings", Describer.Statics(typeof(Texts)) },
                { "threads", threads },
                { "main_thread", new Obj
                    {
                        { "managed_id", Thread.CurrentThread.ManagedThreadId },
                        { "os_tid", Parked.GetCurrentThreadId() },
                        { "frames", new string[] { "Pry.Fixture.Program.Listen", "Pry.Fixture.Program.Run", "Pry.Fixture.Program.Main" } }
                    }
                },
                { "memory_assembly", payload.GetName().Name },
                { "memory_assembly_info", memoryAssembly },
                { "dynamic_method", Parking.DynamicName },
                { "statics", Describer.Statics(typeof(Known)) },
                { "on_demand", new Obj { { "method", "Pry.Fixture.OnDemand.CompiledOnRequest" }, { "compile", "compile" }, { "heat", "heat" } } },
                { "churn", Churn.Describe() },
                { "winforms", desktop }
            };
            Json.Write(Answer("rehearsal"));
            string text = Json.Write(manifest);
            if (manifestPath != null)
            {
                File.WriteAllText(manifestPath, text + "\n", Encoding.ASCII);
            }
            Say(text);

            Listen(holdSeconds);

            Parking.Gate.Set();
            Churn.Stop();
#if WINFORMS
            Desktop.Stop();
#endif
            foreach (Parked one in parked)
            {
                one.Thread.Join(5000);
            }
            GC.KeepAlive(Widgets);
            return 0;
        }

        [MethodImpl(Fixed)]
        private static void Listen(int holdSeconds)
        {
            DateTime until = DateTime.UtcNow.AddSeconds(holdSeconds);
            StreamReader input = new StreamReader(Console.OpenStandardInput(), Encoding.ASCII);
            string line = input.ReadLine();
            while (!string.IsNullOrEmpty(line))
            {
                Say(Json.Write(Answer(line.Trim())));
                line = input.ReadLine();
            }
            while (line == null && DateTime.UtcNow < until)
            {
                Thread.Sleep(100);
            }
        }

        private static Obj Answer(string command)
        {
            switch (command)
            {
                case "compile":
                    return OnDemand.Compile(command, OnDemand.CompiledOnRequest);
                case "heat":
                    return OnDemand.Heat(command, OnDemand.CompiledOnRequest, IsFramework() ? 0 : 5000);
                case "rehearsal":
                    OnDemand.Heat(command, OnDemand.Rehearsal, 0);
                    return OnDemand.Compile(command, OnDemand.Rehearsal);
                case "entries":
                    return Entries.List(command);
                case "emit":
                    return Emitted.Make(command);
                default:
                    if (command.StartsWith("wipe ", StringComparison.Ordinal))
                    {
                        return OwnImage.Wipe(command);
                    }
                    return new Obj { { "ok", false }, { "command", command }, { "error", "unknown command" } };
            }
        }

        private static bool IsFramework()
        {
            return typeof(object).Assembly.GetName().Name == "mscorlib";
        }

        private static Obj LoadPayload()
        {
            byte[] bytes;
            using (Stream stream = typeof(Program).Assembly.GetManifestResourceStream("payload"))
            using (MemoryStream copy = new MemoryStream())
            {
                stream.CopyTo(copy);
                bytes = copy.ToArray();
            }
            payload = Assembly.Load(bytes);
            Type type = payload.GetType("Pry.Fixture.Payload.Hidden", true);
            object result = type.GetMethod("Compute").Invoke(null, new object[] { 10 });
            string hash;
            using (SHA256 sha = SHA256.Create())
            {
                hash = BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
            }
            return new Obj
            {
                { "size", bytes.Length }, { "sha256", hash }, { "type", type.FullName },
                { "method", type.FullName + ".Compute" }, { "argument", 10 }, { "result", result }
            };
        }

        private static void Say(string line)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(line + "\n");
            Stream output = Console.OpenStandardOutput();
            output.Write(bytes, 0, bytes.Length);
            output.Flush();
        }
    }
}

#endif
