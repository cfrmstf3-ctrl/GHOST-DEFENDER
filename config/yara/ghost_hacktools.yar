/*
    GHOST DEFENDER — Hacktools, Stealers & RAT Families (YARA-lite subset)
*/

rule Ghost_Mimikatz_Binary : hacktool credential_access
{
    meta:
        description = "Mimikatz credential dumping tool"
        severity = "critical"
        mitre = "T1003.001 - LSASS Memory"
    strings:
        $a1 = "gentilkiwi" ascii wide nocase
        $a2 = "mimikatz" ascii wide nocase
        $a3 = "sekurlsa::" ascii wide
        $a4 = "kiwi_msv1_0" ascii wide
        $a5 = "lsadump::" ascii wide
        $a6 = "mimilib" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Ghost_Rubeus_Kerberos_Abuse : hacktool credential_access
{
    meta:
        description = "Rubeus Kerberos abuse toolkit"
        severity = "high"
        mitre = "T1558 - Steal or Forge Kerberos Tickets"
    strings:
        $n = "Rubeus" ascii wide
        $c1 = "asktgt" ascii wide
        $c2 = "kerberoast" ascii wide
        $c3 = "asreproast" ascii wide
        $c4 = "s4u" ascii wide fullword
        $c5 = "harvest" ascii wide fullword
        $c6 = "ptt" ascii wide fullword
    condition:
        $n and 3 of ($c*)
}

rule Ghost_SharpHound_Collector : hacktool discovery
{
    meta:
        description = "BloodHound SharpHound Active Directory collector"
        severity = "high"
        mitre = "T1087.002 - Domain Account Discovery"
    strings:
        $a1 = "SharpHound" ascii wide
        $a2 = "BloodHound" ascii wide
        $a3 = "CollectionMethod" ascii wide
        $a4 = "--CollectAllProperties" ascii wide nocase
        $a5 = "SharpHoundCommonLib" ascii wide
    condition:
        3 of them
}

rule Ghost_LaZagne_Password_Recovery : hacktool credential_access
{
    meta:
        description = "LaZagne credential harvesting tool"
        severity = "high"
        mitre = "T1555 - Credentials from Password Stores"
    strings:
        $a1 = "lazagne" nocase
        $a2 = "softwares.browsers" nocase
        $a3 = "softwares.windows" nocase
        $a4 = "laZagne.exe" nocase
        $a5 = "lazagne.config" nocase
    condition:
        2 of them
}

rule Ghost_Impacket_Toolkit : hacktool lateral_movement
{
    meta:
        description = "Impacket remote execution / secrets dumping scripts"
        severity = "high"
        mitre = "T1021.002 - SMB/Windows Admin Shares"
    strings:
        $i = "impacket" nocase
        $t1 = "smbexec" nocase
        $t2 = "wmiexec" nocase
        $t3 = "psexec" nocase
        $t4 = "secretsdump" nocase
        $t5 = "ntlmrelayx" nocase
        $t6 = "atexec" nocase
        $t7 = "dcomexec" nocase
    condition:
        $i and 2 of ($t*)
}

rule Ghost_Tunneling_Proxy_Tools : hacktool command_and_control
{
    meta:
        description = "Chisel / Ligolo-ng / frp reverse tunnelling tools"
        severity = "medium"
        verdict = "alert_only"
        mitre = "T1572 - Protocol Tunneling"
    strings:
        $a1 = "jpillora/chisel"
        $a2 = "nicocha30/ligolo-ng"
        $a3 = "fatedier/frp"
        $a4 = "chisel/share/tunnel"
    condition:
        any of them
}

rule Ghost_UAC_Bypass_Registry_Hijack : privilege_escalation
{
    meta:
        description = "UAC bypass via auto-elevating binary + shell\\open\\command registry hijack"
        severity = "high"
        mitre = "T1548.002 - Bypass User Account Control"
    strings:
        $b1 = "fodhelper" ascii wide nocase
        $b2 = "computerdefaults" ascii wide nocase
        $b3 = "eventvwr" ascii wide nocase
        $b4 = "sdclt" ascii wide nocase
        $r1 = "ms-settings\\shell\\open\\command" ascii wide nocase
        $r2 = "mscfile\\shell\\open\\command" ascii wide nocase
        $r3 = "Folder\\shell\\open\\command" ascii wide nocase
        $r4 = "DelegateExecute" ascii wide nocase
    condition:
        any of ($b*) and 2 of ($r*)
}

rule Ghost_Browser_Credential_Stealer : infostealer
{
    meta:
        description = "Infostealer harvesting Chromium cookies, saved logins and the DPAPI master key"
        severity = "high"
        mitre = "T1555.003 - Credentials from Web Browsers"
    strings:
        $a1 = "\\Network\\Cookies" ascii wide nocase
        $a2 = "Login Data" ascii wide
        $a3 = "Local State" ascii wide
        $a4 = "encrypted_key" ascii wide
        $a5 = "Web Data" ascii wide
        $a6 = "logins.json" ascii wide
        $a7 = "key4.db" ascii wide
        $a8 = "SELECT origin_url, username_value, password_value" ascii wide nocase
    condition:
        4 of them
}

rule Ghost_Crypto_Wallet_Stealer : infostealer
{
    meta:
        description = "Infostealer targeting desktop and browser-extension cryptocurrency wallets"
        severity = "high"
        mitre = "T1005 - Data from Local System"
    strings:
        $w1 = "wallet.dat" ascii wide nocase
        $w2 = "exodus.wallet" ascii wide nocase
        $w3 = "Electrum\\wallets" ascii wide nocase
        $w4 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $w5 = "Ethereum\\keystore" ascii wide nocase
        $w6 = "atomic\\Local Storage" ascii wide nocase
        $w7 = "fhbohimaelbohpjbbldcngcnapndodjp" ascii wide
        $w8 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide
        $w9 = "Coinomi" ascii wide
    condition:
        3 of them
}

rule Ghost_Discord_Token_Grabber : infostealer
{
    meta:
        description = "Discord token grabber (leveldb scraping + token regex + webhook exfiltration)"
        severity = "high"
        mitre = "T1528 - Steal Application Access Token"
    strings:
        $l = "Local Storage\\leveldb" ascii wide nocase
        $d = "discord" ascii wide nocase
        $re1 = "[\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{27}" ascii wide
        $re2 = "mfa\\.[\\w-]{84}" ascii wide
        $re3 = "dQw4w9WgXcQ:" ascii wide
        $hook = "discord.com/api/webhooks" ascii wide nocase
    condition:
        $l and $d and (any of ($re*) or $hook)
}

rule Ghost_Crypto_Clipper : infostealer
{
    meta:
        description = "Clipboard hijacker replacing cryptocurrency addresses"
        severity = "high"
        mitre = "T1115 - Clipboard Data"
    strings:
        $btc = "^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}$" ascii wide
        $eth = "^0x[a-fA-F0-9]{40}$" ascii wide
        $xmr = "^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}$" ascii wide
        $cb1 = "SetClipboardData" ascii wide
        $cb2 = "Clipboard.SetText" ascii wide
        $cb3 = "AddClipboardFormatListener" ascii wide
    condition:
        2 of ($btc, $eth, $xmr) and any of ($cb*)
}

rule Ghost_Telegram_Bot_Exfiltration : exfiltration
{
    meta:
        description = "Data exfiltration through the Telegram Bot API (sendDocument)"
        severity = "medium"
        mitre = "T1567 - Exfiltration Over Web Service"
    strings:
        $api = "api.telegram.org/bot" ascii wide nocase
        $s1 = "sendDocument" ascii wide
        $s2 = "chat_id" ascii wide
    condition:
        $api and $s1 and $s2
}

rule Ghost_Remcos_RAT : rat
{
    meta:
        description = "Remcos remote access trojan"
        severity = "critical"
        mitre = "T1219 - Remote Access Software"
    strings:
        $a1 = "Remcos_Mutex_Inj" ascii wide
        $a2 = "Remcos restarted by watchdog!" ascii wide
        $a3 = "Breaking-Security.Net" ascii wide nocase
        $a4 = "remcos" ascii wide nocase fullword
        $a5 = "licence_code.txt" ascii wide
    condition:
        2 of them
}

rule Ghost_njRAT : rat
{
    meta:
        description = "njRAT / Bladabindi remote access trojan"
        severity = "critical"
        mitre = "T1219 - Remote Access Software"
    strings:
        $sep = "|'|'|" ascii wide
        $fw = "netsh firewall add allowedprogram" ascii wide nocase
        $a1 = "[endof]" ascii wide
        $a2 = "SEE_MASK_NOZONECHECKS" ascii wide
        $a3 = "cmd.exe /c ping 0 -n 2 & del" ascii wide nocase
    condition:
        $sep and 1 of ($fw, $a1, $a2, $a3)
}

rule Ghost_Quasar_Async_DcRAT : rat
{
    meta:
        description = ".NET RAT families (QuasarRAT / AsyncRAT / DcRAT / VenomRAT)"
        severity = "critical"
        mitre = "T1219 - Remote Access Software"
    strings:
        $q1 = "Quasar.Common" ascii wide
        $q2 = "Quasar.Client" ascii wide
        $a1 = "AsyncRAT" ascii wide
        $a2 = "DcRat" ascii wide
        $a3 = "VenomRAT" ascii wide
        $c1 = "Anti_Analysis" ascii wide
        $c2 = "Pastebin" ascii wide
        $c3 = "/c schtasks /create /f /sc onlogon /rl highest /tn" ascii wide nocase
        $c4 = "MessagePackLib" ascii wide
        $c5 = "Plugin.Plugin" ascii wide
    condition:
        (any of ($q*) and 1 of ($c*)) or (any of ($a*) and 2 of ($c*))
}

rule Ghost_XMRig_Miner_Binary : miner
{
    meta:
        description = "XMRig cryptocurrency miner binary or embedded config"
        severity = "high"
        mitre = "T1496 - Resource Hijacking"
    strings:
        $a1 = "donate.v2.xmrig.com" ascii
        $a2 = "xmrig.com" ascii
        $a3 = "\"donate-level\"" ascii
        $a4 = "cpu-max-threads-hint" ascii
        $a5 = "\"randomx\"" ascii
        $a6 = "XMRIG_" ascii
    condition:
        2 of them
}
