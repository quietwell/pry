using System;
using System.Linq;
using System.Reflection;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// The static fields of generic types in .NET Framework, which ClrMD takes for fields without a place. Each
/// variant of the type has descriptions of its own for them, and a number under which every application domain
/// keeps the values. The version of .NET Framework is final, so these places do not change; still each step is
/// checked against something that is known from elsewhere, and what does not fit is not read.
/// </summary>
internal sealed class ObjectsFrameworkStatics(ObjectsLook look)
{
    private const string NotFound = "where .NET Framework keeps the static fields of this generic type could not be found out";
    private const int MaxTypes = 5000, MaxEntries = 1 << 22;

    private readonly uint _pointer = look.PointerSize;
    private readonly long _failures = look.Reader.Failures;      // one object for one field

    /// <summary>Where a static field is in a domain; 0 when the program has not used the type there.</summary>
    public ulong PlaceOf(ClrStaticField field, ClrAppDomain domain, out Found? problem)
    {
        problem = null;
        if (FindNumber(field) is not (uint number, uint offset, bool isObject)
            || !look.Reader.ReadPointer(field.ContainingType.MethodTable + (_pointer == 8 ? 0x18u : 0x14u), out ulong module))
        {
            return Fail(field, out problem);
        }
        // The same module can be there once for each domain.
        ClrModule? home = domain.Modules.FirstOrDefault(m => m.Address == module);
        if (home is null)
            return 0;                       // the domain has not loaded it, so it has no values either
        if (HomeOf(home, domain) is not ulong values
            || !look.Reader.ReadPointer(values + _pointer, out ulong table) || !look.Reader.ReadPointer(values + 2 * _pointer, out ulong count)
            || count > MaxEntries)
        {
            return Fail(field, out problem);
        }
        if (number >= count || table == 0)
            return 0;
        const uint IsAllocated = 4, IsReady = 1;
        ulong entry = table + (ulong)number * 2 * _pointer;
        if (!look.Reader.ReadPointer(entry, out ulong own) || !look.Reader.Read(entry + _pointer, out uint flags))
            return Fail(field, out problem);
        if (own == 0 || (flags & (IsAllocated | IsReady)) != (IsAllocated | IsReady))
            return 0;                       // its static constructor has not run to the end
        // There is first the pointer to the objects and then the numbers, whose offsets count from the pointer on.
        if (!isObject)
            return offset >= _pointer ? own + offset : Fail(field, out problem);
        return look.Reader.ReadPointer(own, out ulong objects) && objects != 0 ? objects + offset : Fail(field, out problem);
    }

    private ulong Fail(ClrStaticField field, out Found? problem)
    {
        look.Reader.MissUnlessExplained(_failures);
        problem = ObjectsValues.Missing(look.ShapeOf(field).Name, NotFound);
        return 0;
    }

    /// <summary>
    /// The number of the type, which comes behind the pointer to its descriptions of static fields. It is them if
    /// they name this type and have this very field, by its number in the metadata.
    /// </summary>
    private (uint Number, uint Offset, bool IsObject)? FindNumber(ClrStaticField field)
    {
        ClrType type = field.ContainingType;
        uint start = _pointer == 8 ? 0x40u : 0x28u, size = _pointer == 8 ? 16u : 12u;
        int fields = type.StaticFields.Length + type.ThreadStaticFields.Length;
        for (uint at = start; at < start + 64 * _pointer; at += _pointer)
        {
            if (!look.Reader.ReadPointer(type.MethodTable + at, out ulong list)
                || !look.Reader.ReadPointer(type.MethodTable + at + _pointer, out ulong number))
                return null;
            if (number >= MaxEntries || !look.Reader.CanExist(list) || list % 4 != 0 || !Begins(list, type.MethodTable))
                continue;
            for (int i = 0; i < fields; i++)
            {
                ulong each = list + (uint)i * size;
                if (!look.Reader.ReadPointer(each, out ulong owner) || !Leads(each, owner, type.MethodTable)
                    || !look.Reader.Read(each + _pointer, out uint first) || !look.Reader.Read(each + _pointer + 4, out uint second))
                    break;
                const uint IsStatic = 1 << 24, IsSpecial = 3 << 25;         // special: of a thread, or data in the file
                if ((first & 0xFF_FFFF) != ((uint)field.Token & 0xFF_FFFF))
                    continue;
                if ((first & (IsStatic | IsSpecial)) != IsStatic)
                    return null;
                var element = (ClrElementType)(second >> 27);
                return ((uint)number, second & 0x7FF_FFFF, element is ClrElementType.Class or ClrElementType.Struct);
            }
        }
        return null;
    }

    /// <summary>Whether there is a pointer to this type. What is tried may be no address at all, which is no hole.</summary>
    private bool Begins(ulong address, ulong type)
    {
        bool begins = false;
        look.Reader.WithDecoy(address, () => begins = look.Reader.ReadPointer(address, out ulong first) && Leads(address, first, type));
        return begins;
    }

    /// <summary>Later versions write down how far away the type is, earlier ones where it is.</summary>
    private bool Leads(ulong at, ulong pointer, ulong type) =>
        pointer == type || (_pointer == 8 ? at + pointer : (uint)(at + pointer)) == type;

    /// <summary>
    /// Where a domain keeps the static fields of a module. The offset of a simple one counts from there, so any
    /// that ClrMD finds leads to it.
    /// </summary>
    private ulong? HomeOf(ClrModule module, ClrAppDomain domain)
    {
        foreach ((ulong table, _) in module.EnumerateTypeDefToMethodTableMap().Take(MaxTypes))
        {
            if (look.Session.IsStopped)
                return null;
            if (look.Heap.GetTypeByMethodTable(table) is not ClrType type || type.MetadataToken == 0 || type.Name?.Contains('<') == true)
                continue;
            foreach (ClrStaticField field in type.StaticFields)
            {
                if (ObjectsValues.SizeOf(field.ElementType, _pointer) != 0 && (field.Attributes & FieldAttributes.HasFieldRVA) == 0
                    && field.GetAddress(domain) is > 0 and ulong address && address > (uint)field.Offset)
                    return address - (uint)field.Offset;
            }
        }
        return null;
    }
}
