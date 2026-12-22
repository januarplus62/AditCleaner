/*
 * Adit Cleaner built-in YARA rules (always loaded, also without internet).
 * Downloaded rule packages (e.g. YARA Forge) are added by the Update Center.
 * Scores follow YARA Forge's convention: >= 70 means a confident detection.
 * Strings use \x escapes so that this rule file does not match its own rules when it is scanned.
 */

rule ADIT_EICAR_Test_File : FILE
{
    meta:
        description = "EICAR antivirus test file (harmless)"
        author = "Adit Cleaner"
        score = 70
    strings:
        $s = "EICAR-STANDARD-ANTIVIRUS-TEST-F\x49LE"
    condition:
        filesize < 256 and $s
}

rule ADIT_Mimikatz_Binary : FILE
{
    meta:
        description = "Windows program containing strings characteristic of the Mimikatz credential-dumping tool"
        author = "Adit Cleaner"
        score = 80
    strings:
        $author = "gentilk\x69wi" ascii wide nocase
        $a1 = "sekurlsa::logonpassw\x6Frds" ascii wide nocase
        $a2 = "lsadump::s\x61m" ascii wide nocase
        $a3 = "kerberos::gold\x65n" ascii wide nocase
        $a4 = "privilege::deb\x75g" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and $author and 2 of ($a*)
}

rule ADIT_LNK_Hidden_PowerShell_Download : FILE
{
    meta:
        description = "Windows shortcut that starts a hidden PowerShell which downloads or decodes code"
        author = "Adit Cleaner"
        score = 70
    strings:
        $ps = "powersh\x65ll" wide nocase
        $h1 = "-w hidd\x65n" wide nocase
        $h2 = "-windowstyle hidd\x65n" wide nocase
        $d1 = "downloadstr\x69ng" wide nocase
        $d2 = "invoke-webreq\x75est" wide nocase
        $d3 = "frombase64str\x69ng" wide nocase
        $d4 = " -enc\x20" wide nocase
    condition:
        uint32(0) == 0x0000004C and $ps and any of ($h*) and any of ($d*)
}

rule ADIT_HTA_Shell_Download
{
    meta:
        description = "HTML application that runs commands and fetches content from the internet"
        author = "Adit Cleaner"
        score = 60
    strings:
        $hta = "<hta:applic\x61tion" ascii nocase
        $sh1 = "WScript.Sh\x65ll" ascii nocase
        $sh2 = "Shell.Applic\x61tion" ascii nocase
        $net1 = "MSXML2.XMLHTT\x50" ascii nocase
        $net2 = "htt\x70://" ascii nocase
        $net3 = "htt\x70s://" ascii nocase
    condition:
        filesize < 2MB and $hta and any of ($sh*) and any of ($net*)
}

rule ADIT_Ransom_Note_Indicators
{
    meta:
        description = "Text that reads like a ransomware ransom note"
        author = "Adit Cleaner"
        score = 55
    strings:
        $a = "your files have been encr\x79pted" ascii wide nocase
        $b = "all your files are encr\x79pted" ascii wide nocase
        $c = "to decr\x79pt your files" ascii wide nocase
        $btc = "bitc\x6Fin" ascii wide nocase
        $tor = ".oni\x6Fn" ascii wide nocase
    condition:
        filesize < 1MB and any of ($a, $b, $c) and any of ($btc, $tor)
}
