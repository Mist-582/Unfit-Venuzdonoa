rule EICAR_Standard_Test_File
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects the standard EICAR anti-malware test signature"
        severity = "critical"
    strings:
        $p1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}"
        $p2 = "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $p1 and $p2 and (@p2 == @p1 + 27)
}
