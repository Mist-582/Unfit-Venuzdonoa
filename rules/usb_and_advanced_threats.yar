rule USB_Autorun_Worm_Dropper
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects autorun.inf or script droppers launching USB worm executables"
        severity = "high"
    strings:
        $auto = "[autorun]" nocase
        $open = "shellexecute=" nocase
        $open2 = "open=" nocase
        $act = "action=" nocase
        $lnk1 = "attrib +h +s" nocase ascii wide
        $lnk2 = "cmd /c start" nocase ascii wide
        $lnk3 = "wscript.shell" nocase ascii wide
        $lnk4 = "createobject(\"scripting.filesystemobject\")" nocase ascii wide
    condition:
        filesize < 512KB and (($auto and ($open or $open2) and ($act or $lnk2)) or ($lnk1 and ($lnk2 or $lnk3 or $lnk4)))
}

rule CryptoMiner_XMRig_Stratum
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects XMRig / Stratum cryptocurrency miner payloads"
        severity = "high"
    strings:
        $s1 = "stratum+tcp://" nocase ascii wide
        $s2 = "stratum+ssl://" nocase ascii wide
        $m1 = "xmrig" nocase ascii wide
        $m2 = "donate-level" ascii
        $m3 = "randomx" nocase ascii
        $m4 = "mining.subscribe" ascii
        $m5 = "cryptonight" nocase ascii
    condition:
        (($s1 or $s2) and ($m1 or $m2 or $m3 or $m4 or $m5)) or ($m1 and $m2 and $m3)
}

rule RAT_AsyncRAT_Remcos_NjRAT_Quasar
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects common Remote Access Trojan family markers"
        severity = "critical"
    strings:
        $r1 = "AsyncClient" nocase ascii wide
        $r2 = "AsyncRAT" nocase ascii wide
        $r3 = "Remcos" nocase ascii wide
        $r4 = "Breaking-Security.Net" nocase ascii wide
        $r5 = "|'|'|" ascii
        $r6 = "lv_keylogger" nocase ascii wide
        $r7 = "Quasar.Client" nocase ascii wide
    condition:
        ($r1 and $r2) or ($r3 and $r4) or ($r5 and $r6) or $r7
}

rule InfoStealer_Crypto_And_Telegram
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects infostealer targeting Telegram tdata and crypto wallets"
        severity = "high"
    strings:
        $w1 = "\\Electrum\\wallets" nocase ascii wide
        $w2 = "\\Exodus\\exodus.wallet" nocase ascii wide
        $w3 = "\\Atomic\\Local Storage\\leveldb" nocase ascii wide
        $tg = "\\Telegram Desktop\\tdata" nocase ascii wide
        $zip = "zip_tdata" nocase ascii wide
        $exfil1 = "api.telegram.org/bot" nocase ascii wide
        $exfil2 = "discord.com/api/webhooks/" nocase ascii wide
    condition:
        (($w1 or $w2 or $w3 or $tg or $zip) and ($exfil1 or $exfil2)) or (2 of ($w1, $w2, $w3) and $tg)
}

rule Defense_Evasion_ShadowCopy_And_AV_Kill
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects ransomware/trojan commands deleting backups or disabling Windows Defender"
        severity = "critical"
    strings:
        $vss1 = "vssadmin delete shadows" nocase ascii wide
        $vss2 = "wmic shadowcopy delete" nocase ascii wide
        $bcd = "bcdedit /set {default} recoveryenabled no" nocase ascii wide
        $wb = "wbadmin delete catalog -quiet" nocase ascii wide
        $mp1 = "Set-MpPreference -DisableRealtimeMonitoring $true" nocase ascii wide
        $mp2 = "Add-MpPreference -ExclusionPath" nocase ascii wide
        $enc = "FromBase64String" nocase ascii wide
    condition:
        $vss1 or $vss2 or $bcd or $wb or ($mp1 and ($mp2 or $enc))
}

rule Webshell_And_Reverse_Shell
{
    meta:
        author = "Unfit Venuzdonoa"
        description = "Detects PHP/ASP webshells and PowerShell TCP reverse shells"
        severity = "critical"
    strings:
        $php1 = "<?php" nocase ascii
        $php2 = "eval($_POST[" nocase ascii
        $php3 = "eval(base64_decode($_" nocase ascii
        $php4 = "shell_exec($_" nocase ascii
        $ps1 = "System.Net.Sockets.TCPClient" nocase ascii wide
        $ps2 = "GetStream()" nocase ascii wide
        $ps3 = "Invoke-Expression" nocase ascii wide
    condition:
        filesize < 512KB and (($php1 and ($php2 or $php3 or $php4)) or ($ps1 and $ps2 and $ps3))
}
