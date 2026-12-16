rule Suspicious_PowerShell_Downloader
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects obfuscated or encoded PowerShell download cradles"
        severity = "high"
    strings:
        $ps = "powershell" nocase
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "FromBase64String" nocase
        $dl1 = "Net.WebClient" nocase
        $dl2 = "DownloadString" nocase
        $dl3 = "Invoke-Expression" nocase
        $amsi = "AmsiUtils" nocase
        $bypass = "-ExecutionPolicy Bypass" nocase
    condition:
        filesize < 512KB and (($amsi and ($ps or $enc1 or $enc2 or $dl3 or $bypass)) or ($ps and ($enc1 or $enc2) and ($dl1 or $dl2 or $dl3 or $bypass)))
}

rule Suspicious_HTA_VBS_Dropper
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects WScript/Shell execution inside script droppers"
        severity = "high"
    strings:
        $ws = "WScript.Shell" nocase
        $adodb = "ADODB.Stream" nocase
        $xml = "MSXML2.XMLHTTP" nocase
        $run = ".Run(" nocase
    condition:
        filesize < 512KB and $ws and ($adodb or $xml) and $run
}
