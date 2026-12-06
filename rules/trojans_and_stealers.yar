rule Credential_Stealer_Indicators
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects common browser credential and token stealer artifacts"
        severity = "high"
    strings:
        $dpapi = "CryptUnprotectData" ascii
        $chrome = "\\Google\\Chrome\\User Data\\Default\\Login Data" nocase ascii wide
        $edge = "\\Microsoft\\Edge\\User Data\\Default\\Login Data" nocase ascii wide
        $discord = "discord.com/api/webhooks/" nocase ascii wide
        $leveldb = "\\discord\\Local Storage\\leveldb" nocase ascii wide
    condition:
        ($dpapi and ($chrome or $edge)) or ($discord and $leveldb)
}

rule Process_Injection_APIs
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects classic remote process injection Win32 API combination"
        severity = "medium"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 8MB and 3 of them
}

rule Mimikatz_And_LSASS_Dump
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects Mimikatz / LSASS credential dumping strings"
        severity = "critical"
    strings:
        $m1 = "sekurlsa::logonpasswords" nocase ascii wide
        $m2 = "gentilkiwi" nocase ascii wide
        $m3 = "lsadump::sam" nocase ascii wide
        $m4 = "MiniDumpWriteDump" ascii
        $m5 = "lsass.exe" nocase ascii wide
    condition:
        $m1 or $m2 or $m3 or ($m4 and $m5)
}
