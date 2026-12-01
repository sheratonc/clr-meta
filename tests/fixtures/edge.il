// Second fixture for clr-meta: signature forms the C# compiler never emits,
// written in IL assembler. Arrays with sizes and lower bounds, modopt,
// explicit `this`, typedref and function pointer parameters, global
// (module-level) methods and fields, a vararg definition and its call site,
// a nested TypeRef and a type from another module.
// Rebuild with build.cmd (ilasm from .NET Framework 4.x).

.assembly extern mscorlib
{
  .publickeytoken = (B7 7A 5C 56 19 34 E0 89)
  .ver 4:0:0:0
}
.assembly edge
{
  .ver 0:3:0:0
}
.module edge.dll
.module extern helper.dll

.field static int32[0...3, 2...] Matrix
.field static int32 modopt([mscorlib]System.Runtime.CompilerServices.IsLong) Counter

.method public static void Global(int32[5] fixedSize, string[-1...1] centred) cil managed
{
  ret
}

.method public static vararg int32 Total(int32 first) cil managed
{
  .maxstack 2
  .locals init (valuetype [mscorlib]System.ArgIterator it)
  ldloca.s it
  arglist
  call instance void [mscorlib]System.ArgIterator::.ctor(valuetype [mscorlib]System.RuntimeArgumentHandle)
  ldarg.0
  ret
}

.method public static int32 CallTotal() cil managed
{
  .maxstack 4
  ldc.i4.1
  ldc.i4.2
  ldc.i8 3
  call vararg int32 Total(int32, ..., int32, int64)
  ret
}

.namespace Edge
{
  .class public auto ansi sealed beforefieldinit Shapes extends [mscorlib]System.Object
  {
    .field public static float64[,] Plane
    .field public static valuetype [mscorlib]System.Environment/SpecialFolder Folder
    .field public static class [.module helper.dll]Helper.Thing Remote

    .method public static void Bounds(int32[0...3, 0...3] grid, int32[1...] oneBased) cil managed
    {
      ret
    }

    .method public static int32 modopt([mscorlib]System.Runtime.CompilerServices.CallConvCdecl) Optional(int32 modopt([mscorlib]System.Runtime.CompilerServices.IsConst)* p) cil managed
    {
      ldc.i4.0
      ret
    }

    .method public static void Refs(typedref tr, method int32 *(int32, int32) fn, method instance explicit void *(object) callback) cil managed
    {
      ret
    }

    .method public instance explicit void ExplicitThis(class Edge.Shapes self) cil managed
    {
      ret
    }

    .method public static void Pinned() cil managed
    {
      .maxstack 1
      .locals init (int32& pinned p, string pinned s, object o)
      ldnull
      stloc.2
      ret
    }

    .method public static int32 Protected(int32 x) cil managed
    {
      .maxstack 2
      .locals init (int32 result)
      .try
      {
        .try
        {
          ldarg.0
          ldc.i4.0
          div
          stloc.0
          leave.s done
        }
        fault
        {
          endfault
        }
      }
      catch [mscorlib]System.DivideByZeroException
      {
        pop
        ldc.i4.m1
        stloc.0
        leave.s done
      }
    done:
      ldloc.0
      ret
    }

    .method public specialname rtspecialname instance void .ctor() cil managed
    {
      ldarg.0
      call instance void [mscorlib]System.Object::.ctor()
      ret
    }
  }
}
