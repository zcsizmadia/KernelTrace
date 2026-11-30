#if !NET11_0_OR_GREATER
namespace System.Runtime.CompilerServices;

/// <summary>
/// Polyfill for the attribute the C# 15 compiler emits on <c>closed</c> types.
/// It ships in the .NET 11 runtime; this copy lets <c>closed</c> compile for net10.0.
/// </summary>
[AttributeUsage(AttributeTargets.Class, Inherited = false)]
internal sealed class IsClosedTypeAttribute : Attribute;
#endif
