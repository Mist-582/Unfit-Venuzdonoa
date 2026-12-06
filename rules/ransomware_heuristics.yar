rule Ransomware_Shadow_Copy_Destruction
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects commands commonly executed by ransomware to wipe shadow copies and recovery"
        severity = "critical"
    strings:
        $vss1 = "vssadmin delete shadows" nocase
        $vss2 = "vssadmin.exe delete shadows" nocase
        $wmic = "wmic shadowcopy delete" nocase
        $bcd = "bcdedit /set {default} recoveryenabled no" nocase
        $wb = "wbadmin delete catalog" nocase
    condition:
        any of them
}

rule Ransomware_Generic_Note_Indicators
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects common extortion note patterns in text/note files"
        severity = "high"
    strings:
        $n1 = "All your files have been encrypted" nocase
        $n2 = "recover your files" nocase
        $n3 = "onion" nocase
        $n4 = "bitcoin" nocase
        $n5 = "decryption key" nocase
    condition:
        filesize < 65536 and uint16(0) != 0x5A4D and uint32(0) != 0x04034B50 and ($n1 or ($n2 and ($n3 or $n4 or $n5)))
}
