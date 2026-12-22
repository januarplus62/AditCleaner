using System.Buffers.Binary;
using System.Text;

namespace AditCleaner.Core.Detection;

/// <summary>
/// Minimal, bounds-checked Portable Executable (PE) header parser for static analysis.
/// It only reads headers and section tables; it never maps or runs the image.
/// </summary>
public sealed class PeFile
{
    public const uint ScnMemExecute = 0x20000000;
    public const uint ScnMemWrite = 0x80000000;

    public bool Is64Bit { get; private init; }
    public ushort Machine { get; private init; }
    public ushort Characteristics { get; private init; }
    public uint EntryPointRva { get; private init; }
    public bool IsDll => (Characteristics & 0x2000) != 0;
    public bool HasEmbeddedSignature { get; private init; }
    public IReadOnlyList<PeSection> Sections { get; private init; } = [];

    public static bool LooksLikePe(ReadOnlySpan<byte> data) =>
        data.Length >= 0x40 && data[0] == (byte)'M' && data[1] == (byte)'Z';

    /// <summary>Returns null if the data is not a well-formed PE image (does not throw on malformed input).</summary>
    public static PeFile? TryParse(ReadOnlySpan<byte> data)
    {
        try { return Parse(data); }
        catch (Exception e) when (e is ArgumentOutOfRangeException or IndexOutOfRangeException or InvalidDataException)
        {
            return null;
        }
    }

    private static PeFile? Parse(ReadOnlySpan<byte> d)
    {
        if (!LooksLikePe(d)) return null;
        int peOff = BinaryPrimitives.ReadInt32LittleEndian(d[0x3C..]);
        if (peOff <= 0 || peOff > d.Length - 24 || peOff > 16 * 1024 * 1024) return null;
        if (!d.Slice(peOff, 4).SequenceEqual("PE\0\0"u8)) return null;

        int coff = peOff + 4;
        ushort machine = BinaryPrimitives.ReadUInt16LittleEndian(d[coff..]);
        ushort numSections = BinaryPrimitives.ReadUInt16LittleEndian(d[(coff + 2)..]);
        ushort optSize = BinaryPrimitives.ReadUInt16LittleEndian(d[(coff + 16)..]);
        ushort characteristics = BinaryPrimitives.ReadUInt16LittleEndian(d[(coff + 18)..]);

        int opt = coff + 20;
        if (opt + 2 > d.Length) return null;
        ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(d[opt..]);
        bool is64 = magic == 0x20b;
        if (magic != 0x10b && !is64) return null;
        uint entry = opt + 20 <= d.Length ? BinaryPrimitives.ReadUInt32LittleEndian(d[(opt + 16)..]) : 0;

        // Data directory #4 = Certificate (Authenticode) table.
        int dataDirOff = opt + (is64 ? 112 : 96);
        bool hasSig = false;
        if (dataDirOff + 5 * 8 <= d.Length && dataDirOff + 5 * 8 <= opt + optSize)
        {
            uint certSize = BinaryPrimitives.ReadUInt32LittleEndian(d[(dataDirOff + 4 * 8 + 4)..]);
            hasSig = certSize > 0;
        }

        var sections = new List<PeSection>();
        int secTable = opt + optSize;
        for (int i = 0; i < Math.Min((int)numSections, 96); i++)
        {
            int s = secTable + i * 40;
            if (s + 40 > d.Length) break;
            string name = Encoding.ASCII.GetString(d.Slice(s, 8)).TrimEnd('\0');
            uint vsize = BinaryPrimitives.ReadUInt32LittleEndian(d[(s + 8)..]);
            uint va = BinaryPrimitives.ReadUInt32LittleEndian(d[(s + 12)..]);
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(d[(s + 16)..]);
            uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(d[(s + 20)..]);
            uint ch = BinaryPrimitives.ReadUInt32LittleEndian(d[(s + 36)..]);

            double entropy = 0;
            if (rawSize > 0 && rawPtr < d.Length)
            {
                int len = (int)Math.Min(rawSize, (uint)(d.Length - (int)rawPtr));
                entropy = Entropy.Shannon(d.Slice((int)rawPtr, len));
            }
            sections.Add(new PeSection(name, va, vsize, rawPtr, rawSize, ch, entropy));
        }

        return new PeFile
        {
            Is64Bit = is64,
            Machine = machine,
            Characteristics = characteristics,
            EntryPointRva = entry,
            HasEmbeddedSignature = hasSig,
            Sections = sections,
        };
    }

    public PeSection? SectionContainingRva(uint rva) =>
        Sections.FirstOrDefault(s => rva >= s.VirtualAddress && rva < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize));
}

public sealed record PeSection(string Name, uint VirtualAddress, uint VirtualSize, uint RawPointer, uint RawSize,
    uint Characteristics, double Entropy)
{
    public bool IsExecutable => (Characteristics & PeFile.ScnMemExecute) != 0;
    public bool IsWritable => (Characteristics & PeFile.ScnMemWrite) != 0;
}

public static class Entropy
{
    /// <summary>Shannon entropy in bits per byte (0..8). Values above ~7.2 usually mean compressed or encrypted data.</summary>
    public static double Shannon(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;
        double e = 0, n = data.Length;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            double p = c / n;
            e -= p * Math.Log2(p);
        }
        return e;
    }
}
