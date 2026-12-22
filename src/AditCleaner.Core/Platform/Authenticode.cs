using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using AditCleaner.Core.Audit;

namespace AditCleaner.Core.Platform;

/// <summary>
/// Verifies a file's embedded Authenticode signature with WinVerifyTrust (no network revocation check,
/// so it never sends anything online). Windows' own binaries are usually catalog-signed and have no embedded
/// signature; files under %WINDIR% are therefore reported as <see cref="SignatureStatus.SystemCatalog"/>
/// instead of "unsigned". Results are cached per path.
/// </summary>
public static partial class Authenticode
{
    private static readonly ConcurrentDictionary<string, SignatureStatus> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);

    public static SignatureStatus Check(string? path)
    {
        if (string.IsNullOrEmpty(path) || !OperatingSystem.IsWindows()) return SignatureStatus.Unknown;
        return Cache.GetOrAdd(path, Verify);
    }

    private static SignatureStatus Verify(string path)
    {
        try
        {
            if (!File.Exists(path)) return SignatureStatus.Unknown;
            int r = WinVerify(path);
            if (r == 0) return SignatureStatus.Signed;
            if (r is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
            {
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                return NetworkAnalyzer.IsUnder(path, win) ? SignatureStatus.SystemCatalog : SignatureStatus.Unsigned;
            }
            return SignatureStatus.Invalid;
        }
        catch (Exception)
        {
            return SignatureStatus.Unknown;
        }
    }

    private static int WinVerify(string path)
    {
        IntPtr pPath = Marshal.StringToCoTaskMemUni(path);
        var fileInfo = new WinTrustFileInfo { cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(), pcwszFilePath = pPath };
        IntPtr pFile = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
        IntPtr pData = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustData>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2,               // WTD_UI_NONE
                fdwRevocationChecks = 0,      // WTD_REVOKE_NONE
                dwUnionChoice = 1,            // WTD_CHOICE_FILE
                pFile = pFile,
                dwStateAction = 1,            // WTD_STATEACTION_VERIFY
                dwProvFlags = 0x00001000 | 0x00000040, // WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
            };
            Marshal.StructureToPtr(data, pData, false);
            Guid action = GenericVerifyV2;
            int result = WinVerifyTrust(IntPtr.Zero, ref action, pData);

            // Release the state data.
            data = Marshal.PtrToStructure<WinTrustData>(pData);
            data.dwStateAction = 2;           // WTD_STATEACTION_CLOSE
            Marshal.StructureToPtr(data, pData, true);
            WinVerifyTrust(IntPtr.Zero, ref action, pData);
            return result;
        }
        finally
        {
            Marshal.FreeCoTaskMem(pData);
            Marshal.FreeCoTaskMem(pFile);
            Marshal.FreeCoTaskMem(pPath);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [LibraryImport("wintrust.dll")]
    private static partial int WinVerifyTrust(IntPtr hwnd, ref Guid action, IntPtr data);
}
