using System.Runtime.InteropServices;

namespace AditCleaner.Core.Platform;

/// <summary>Recycle Bin size and emptying through the Shell API (the same mechanism Explorer uses).</summary>
public static partial class RecycleBin
{
    [StructLayout(LayoutKind.Sequential)]
    private struct ShQueryRbInfo
    {
        public int cbSize;
        public long i64Size;
        public long i64NumItems;
    }

    public static (long Bytes, long Items)? Query()
    {
        if (!OperatingSystem.IsWindows()) return null;
        var info = new ShQueryRbInfo { cbSize = Marshal.SizeOf<ShQueryRbInfo>() };
        return SHQueryRecycleBinW(null, ref info) == 0 ? (info.i64Size, info.i64NumItems) : null;
    }

    /// <summary>Empties the Recycle Bin of all drives. The caller must have the user's confirmation.</summary>
    public static bool Empty()
    {
        if (!OperatingSystem.IsWindows()) return false;
        const uint SHERB_NOCONFIRMATION = 0x1, SHERB_NOPROGRESSUI = 0x2, SHERB_NOSOUND = 0x4;
        int hr = SHEmptyRecycleBinW(IntPtr.Zero, null, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
        // E_UNEXPECTED (0x8000FFFF) is returned when the bin is already empty.
        return hr == 0 || hr == unchecked((int)0x8000FFFF);
    }

    [LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int SHQueryRecycleBinW(string? rootPath, ref ShQueryRbInfo info);

    [LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int SHEmptyRecycleBinW(IntPtr hwnd, string? rootPath, uint flags);
}
