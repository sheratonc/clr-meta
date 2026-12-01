// Test fixture for clr-meta. Every construct here exercises a different
// part of the metadata: generics, nesting, properties, events, enums,
// structs, interfaces, varargs, pointers, arrays with bounds, custom
// modifiers, P/Invoke, constants, exception handling and user strings.
// Rebuild with build.cmd; the output is deterministic.

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

[assembly: System.Reflection.AssemblyVersion("1.2.0.0")]

namespace System.Runtime.CompilerServices
{
    // .NET Framework has no IsExternalInit; declaring it lets `init`
    // accessors compile, and their setters carry modreq(IsExternalInit).
    internal static class IsExternalInit { }
}

namespace Sample
{
    public static class Calculator
    {
        public const double Pi = 3.14159;
        public const string Name = "calc";
        private static int s_calls;
        public static volatile int Pending;

        public static int Add(int a, int b)
        {
            s_calls++;
            return a + b;
        }

        public static long Scale(long value, int factor = 2) => value * factor;

        public static ref readonly int Calls => ref s_calls;

        // A vararg method, and a call site that passes extra arguments.
        public static int Sum(int count, __arglist)
        {
            var it = new ArgIterator(__arglist);
            int total = 0;
            for (int i = 0; i < count; i++)
                total += __refvalue(it.GetNextArg(), int);
            return total;
        }

        public static int SumOfThree() => Sum(3, __arglist(1, 2, 3));

        public static string Classify(int n)
        {
            switch (n)
            {
                case 0: return "zero";
                case 1: return "one";
                case 2: return "two";
                case 3: return "three";
                default: return n < 0 ? "negative" : "many";
            }
        }
    }

    public interface IShape
    {
        double Area { get; }
        string Describe(in Point origin);
    }

    public abstract class Shape : IShape
    {
        public event EventHandler Changed;

        public abstract double Area { get; }

        public virtual string Describe(in Point origin) =>
            "shape at " + origin.X + "," + origin.Y;

        protected void OnChanged() => Changed?.Invoke(this, EventArgs.Empty);
    }

    public sealed class Circle : Shape
    {
        private readonly double _radius;

        public Circle(double radius) { _radius = radius; }

        public override double Area => Pi * _radius * _radius;

        public double Radius { get; init; }

        private const double Pi = 3.141592653589793;
    }

    public struct Point
    {
        public int X;
        public int Y;

        public Point(int x, int y) { X = x; Y = y; }
    }

    [Flags]
    public enum Access : byte
    {
        None = 0,
        Read = 1,
        Write = 2,
        ReadWrite = Read | Write,
    }

    public enum Color : long { Red = -1, Green = 0, Blue = 0x100000000 }

    public delegate int Transform(int value);

    [StructLayout(LayoutKind.Explicit, Size = 8)]
    public struct Union
    {
        [FieldOffset(0)] public long Whole;
        [FieldOffset(0)] public int Low;
        [FieldOffset(4)] public int High;
    }

    public unsafe struct Buffer16
    {
        public fixed byte Data[16];
    }
}

namespace Sample.Collections
{
    public interface IRegistry<TKey, TValue> where TKey : IComparable<TKey>
    {
        TValue this[TKey key] { get; }
    }

    public class Registry<T> : IRegistry<string, T> where T : class, new()
    {
        private readonly Dictionary<string, T> _items = new Dictionary<string, T>();
        private readonly List<T> _order = new List<T>();

        public T this[string key] => _items[key];

        public List<T> Get() => _order;

        public void Add(string key, T item)
        {
            _items[key] = item;
            _order.Add(item);
        }

        public TOut Convert<TOut>(Func<T, TOut> convert, int index) => convert(_order[index]);

        public static Registry<T> Create() => new Registry<T>();

        public IEnumerable<string> Keys()
        {
            foreach (var key in _items.Keys)
                yield return key;
        }

        // A nested generic type inside a generic type.
        public class Entry<TTag>
        {
            public T Value;
            public TTag Tag;
            public KeyValuePair<TTag, T> Pair() => new KeyValuePair<TTag, T>(Tag, Value);
        }

        public struct Cursor
        {
            public int Position;
        }
    }

    public static class Algorithms
    {
        public static T Max<T>(T a, T b) where T : IComparable<T> => a.CompareTo(b) >= 0 ? a : b;

        public static int MaxOfInts() => Max(3, 4) + Max<int>(1, 2);

        public static unsafe int Sum<T>(T* values, int count) where T : unmanaged
        {
            int total = 0;
            for (int i = 0; i < count; i++)
                total += sizeof(T);
            return total;
        }
    }
}

namespace Sample.Native
{
    public static unsafe class Interop
    {
        [DllImport("kernel32.dll", EntryPoint = "GetTickCount")]
        public static extern uint Ticks();

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int MessageBoxW(IntPtr hwnd, string text, string caption, uint type);

        public static int* Offset(int* p, int n) => p + n;

        public static void** Indirect(void** pp) => pp;

        public static int Pinned(int[] values)
        {
            fixed (int* p = values)
            {
                return *p;
            }
        }

        public static int Stack()
        {
            int* p = stackalloc int[4];
            p[0] = 7;
            return p[0];
        }

        public static int Call(delegate*<int, int> f, int x) => f(x);

        public static delegate* unmanaged[Cdecl]<int, int> Native(delegate* unmanaged[Stdcall]<byte*, void> f) => null;

        private static int Twice(int x) => x * 2;

        public static int CallTwice() => Call(&Twice, 21);

        public static int Typed(int value)
        {
            TypedReference tr = __makeref(value);
            return __refvalue(tr, int);
        }
    }

    public static class Arrays
    {
        public static int[,] Grid = new int[3, 4];
        public static int[][] Jagged;
        public static string[,,] Cube;
        private static readonly byte[] s_table = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

        public static int Corner(int[,] grid) => grid[0, 0] + grid.GetLength(1);

        public static byte Lookup(int i) => s_table[i];
    }

    public static class Errors
    {
        public static string Guard(Func<int> f)
        {
            try
            {
                return f().ToString();
            }
            catch (DivideByZeroException e) when (e.Message.Length > 0)
            {
                return "filtered: " + e.Message;
            }
            catch (InvalidOperationException)
            {
                return "invalid";
            }
            finally
            {
                Console.WriteLine("done ✓ \"quoted\"\ttabbed");
            }
        }
    }
}

#if SAMPLE_EXE
namespace Sample.App
{
    public static class Program
    {
        public static int Main(string[] args)
        {
            Console.WriteLine("Hello from the sample, {0} args", args.Length);
            return Sample.Calculator.Add(args.Length, 1);
        }
    }
}
#endif
