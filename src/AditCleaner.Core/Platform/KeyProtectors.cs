using System.Runtime.InteropServices;
using AditCleaner.Core.Abstractions;

namespace AditCleaner.Core.Platform;

/// <summary>Windows DPAPI (CurrentUser scope) via P/Invoke — no NuGet dependency.</summary>
public sealed partial class DpapiKeyProtector : IKeyProtector
{
    private static readonly byte[] Entropy = "AditCleaner.Quarantine.v1"u8.ToArray();

    public byte[] Protect(byte[] plain) => Run(plain, protect: true);
    public byte[] Unprotect(byte[] protectedBytes) => Run(protectedBytes, protect: false);

    private static byte[] Run(byte[] input, bool protect)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("DPAPI hanya tersedia di Windows.");
        var inBlob = new DataBlob();
        var entBlob = new DataBlob();
        var outBlob = new DataBlob();
        var hIn = GCHandle.Alloc(input, GCHandleType.Pinned);
        var hEnt = GCHandle.Alloc(Entropy, GCHandleType.Pinned);
        try
        {
            inBlob = new DataBlob { cbData = input.Length, pbData = hIn.AddrOfPinnedObject() };
            entBlob = new DataBlob { cbData = Entropy.Length, pbData = hEnt.AddrOfPinnedObject() };
            const int CRYPTPROTECT_UI_FORBIDDEN = 0x1;
            bool ok = protect
                ? CryptProtectData(ref inBlob, null, ref entBlob, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob)
                : CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entBlob, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob);
            if (!ok) throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
            var result = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
            return result;
        }
        finally
        {
            hIn.Free();
            hEnt.Free();
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [LibraryImport("crypt32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(ref DataBlob dataIn, string? description, ref DataBlob entropy,
        IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(ref DataBlob dataIn, IntPtr description, ref DataBlob entropy,
        IntPtr reserved, IntPtr prompt, int flags, out DataBlob dataOut);

    [LibraryImport("kernel32.dll")]
    private static partial IntPtr LocalFree(IntPtr mem);
}

/// <summary>
/// Non-Windows / test fallback: stores the key as-is. Only used by the self-test runner on CI;
/// the Windows app always uses <see cref="DpapiKeyProtector"/>.
/// </summary>
public sealed class PlainKeyProtector : IKeyProtector
{
    public byte[] Protect(byte[] plain) => plain;
    public byte[] Unprotect(byte[] protectedBytes) => protectedBytes;
}
