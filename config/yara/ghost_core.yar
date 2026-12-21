/*
    GHOST DEFENDER — Core File-Format & Malware Family Rules (YARA-lite subset)

    meta keys understood by the engine:
      description  human readable explanation (shown in alerts)
      severity     critical | high | medium | low
      verdict      quarantine | alert_only  (default: quarantine for critical/high)
      mitre        ATT&CK technique reference
*/

private rule Ghost_Is_PE { condition: uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 }
private rule Ghost_Is_ELF { condition: uint32(0) == 0x464C457F }
private rule Ghost_Is_LNK { condition: uint32(0) == 0x0000004C and uint32(4) == 0x00021401 }

rule Ghost_PE_XOR_Encoded_Executable : dropper evasion
{
    meta:
        description = "Single-byte XOR-encrypted Windows executable embedded in file (staged dropper payload)"
        severity = "high"
        mitre = "T1027.013 - Encrypted/Encoded File"
    strings:
        $dos = "This program cannot be run in DOS mode" xor(1-255)
    condition:
        $dos and filesize < 64MB
}

rule Ghost_Executable_Inside_Document : dropper
{
    meta:
        description = "Plain Windows executable embedded inside a PDF or RTF document"
        severity = "high"
        mitre = "T1027.009 - Embedded Payloads"
    strings:
        $dos = "This program cannot be run in DOS mode"
    condition:
        (uint32(0) == 0x46445025 or uint32(0) == 0x74725C7B) and $dos
}

rule Ghost_Metasploit_Shellcode_Prologue : shellcode
{
    meta:
        description = "Metasploit/Meterpreter block_api shellcode prologue (x86/x64)"
        severity = "critical"
        mitre = "T1055 - Process Injection"
    strings:
        $x86 = { FC E8 82 00 00 00 60 89 E5 31 C0 64 8B 50 30 }
        $x86b = { FC E8 8? 00 00 00 60 89 E5 31 D2 64 8B 52 30 }
        $x64 = { FC 48 83 E4 F0 E8 C? 00 00 00 41 51 41 50 52 51 56 48 31 D2 65 48 8B 52 60 }
    condition:
        any of them
}

rule Ghost_CobaltStrike_Beacon_Config : c2 cobaltstrike
{
    meta:
        description = "Cobalt Strike Beacon XOR-encoded configuration block (3.x / 4.x)"
        severity = "critical"
        mitre = "T1071.001 - Web Protocols C2"
    strings:
        $cfg_v3 = { 69 68 69 68 69 6B ?? ?? 69 6B 69 68 69 6B ?? ?? 69 6A }
        $cfg_v4 = { 2E 2F 2E 2F 2E 2C ?? ?? 2E 2C 2E 2F 2E 2C ?? ?? 2E }
    condition:
        any of them
}

rule Ghost_CobaltStrike_Beacon_Strings : c2 cobaltstrike
{
    meta:
        description = "Cobalt Strike Beacon implant strings"
        severity = "critical"
        mitre = "T1071.001 - Web Protocols C2"
    strings:
        $s1 = "%s as %s\\%s: %d"
        $s2 = "beacon.x64.dll"
        $s3 = "beacon.dll"
        $s4 = "%%IMPORT%%"
        $s5 = "could not spawn %s: %d"
        $s6 = "Started service %s on %s"
        $s7 = "ReflectiveLoader"
    condition:
        3 of them
}

rule Ghost_Sliver_Implant : c2 sliver
{
    meta:
        description = "Sliver C2 implant (Go) artefacts"
        severity = "critical"
        mitre = "T1071 - Application Layer Protocol"
    strings:
        $a1 = "github.com/bishopfox/sliver/protobuf"
        $a2 = "sliverpb"
        $a3 = "bishopfox/sliver/implant"
        $a4 = "commonpb.Request"
    condition:
        2 of them
}

rule Ghost_Meterpreter_Payload : c2 metasploit
{
    meta:
        description = "Metasploit Meterpreter stage (metsrv) strings"
        severity = "critical"
        mitre = "T1059 - Command and Scripting Interpreter"
    strings:
        $a1 = "metsrv.dll" nocase
        $a2 = "stdapi_sys_process_execute"
        $a3 = "core_channel_open"
        $a4 = "ReflectiveLoader"
        $a5 = "core_loadlib"
    condition:
        2 of them
}

rule Ghost_LNK_Command_Execution : lnk initial_access
{
    meta:
        description = "Windows shortcut (.lnk) launching a script interpreter with suspicious arguments"
        severity = "high"
        mitre = "T1204.002 - Malicious File"
    strings:
        $exe1 = "powershell" wide nocase
        $exe2 = "cmd.exe" wide nocase
        $exe3 = "mshta" wide nocase
        $exe4 = "rundll32" wide nocase
        $exe5 = "regsvr32" wide nocase
        $exe6 = "wscript" wide nocase
        $exe7 = "cscript" wide nocase
        $exe8 = "certutil" wide nocase
        $exe9 = "bitsadmin" wide nocase
        $arg1 = "-enc" wide nocase
        $arg2 = "hidden" wide nocase
        $arg3 = "http" wide nocase
        $arg4 = "/c " wide nocase
        $arg5 = "-nop" wide nocase
        $arg6 = "javascript:" wide nocase
        $arg7 = "vbscript:" wide nocase
        $arg8 = "-urlcache" wide nocase
        $arg9 = "%temp%" wide nocase
    condition:
        Ghost_Is_LNK and any of ($exe*) and any of ($arg*)
}

rule Ghost_LNK_Oversized_Appended_Payload : lnk dropper
{
    meta:
        description = "Shortcut file with an abnormally large body (appended/embedded payload)"
        severity = "medium"
        mitre = "T1027.009 - Embedded Payloads"
    condition:
        Ghost_Is_LNK and filesize > 250KB
}

rule Ghost_ISO_Image_With_Shortcut_Or_Script : container motw_bypass
{
    meta:
        description = "ISO disk image carrying a shortcut / script / executable (Mark-of-the-Web bypass delivery)"
        severity = "medium"
        verdict = "alert_only"
        mitre = "T1553.005 - Mark-of-the-Web Bypass"
    strings:
        $l1 = ".LNK;1" nocase
        $l2 = { 00 2E 00 6C 00 6E 00 6B }
        $l3 = ".BAT;1" nocase
        $l4 = ".JS;1" nocase
        $l5 = ".VBS;1" nocase
        $l6 = ".HTA;1" nocase
        $l7 = { 00 2E 00 62 00 61 00 74 }
        $l8 = { 00 2E 00 68 00 74 00 61 }
    condition:
        uint32(0x8001) == 0x30304443 and any of them
}

rule Ghost_OneNote_Embedded_Script : onenote initial_access
{
    meta:
        description = "OneNote document embedding an executable/script attachment"
        severity = "high"
        mitre = "T1566.001 - Spearphishing Attachment"
    strings:
        $embedded = { E7 16 E3 BD 65 26 11 45 A4 C4 8D 4D 0B 7A 9E AC }
        $e1 = ".hta" wide nocase
        $e2 = ".bat" wide nocase
        $e3 = ".cmd" wide nocase
        $e4 = ".vbs" wide nocase
        $e5 = ".js" wide nocase fullword
        $e6 = ".exe" wide nocase
        $e7 = ".ps1" wide nocase
        $e8 = ".lnk" wide nocase
        $e9 = ".wsf" wide nocase
    condition:
        uint32(0) == 0x7B5C52E4 and $embedded and any of ($e*)
}

rule Ghost_HTML_Smuggling : html dropper
{
    meta:
        description = "HTML smuggling: script assembles a Base64 blob and forces a file download"
        severity = "high"
        mitre = "T1027.006 - HTML Smuggling"
    strings:
        $blob = "new Blob(" nocase
        $url = "createObjectURL" nocase
        $ms = "msSaveOrOpenBlob" nocase
        $dl = ".download" nocase
        $click = ".click()" nocase
        $atob = "atob(" nocase
        $b64 = /[A-Za-z0-9+\/]{4096}/
    condition:
        filesize < 30MB and $blob and ($url or $ms) and ($dl or $click) and ($atob or $b64)
}

rule Ghost_Ransom_Note_Content : ransomware
{
    meta:
        description = "Ransom note text (encrypted files + payment/Tor contact instructions)"
        severity = "high"
        mitre = "T1486 - Data Encrypted for Impact"
    strings:
        $a1 = "files have been encrypted" nocase
        $a2 = "files are encrypted" nocase
        $a3 = "been encrypted by" nocase
        $p1 = "bitcoin" nocase
        $p2 = "monero" nocase
        $p3 = "BTC" fullword
        $c1 = "tor browser" nocase
        $c2 = ".onion" nocase
        $c3 = "decryptor" nocase
        $c4 = "private key" nocase
        $c5 = "do not rename" nocase
        $c6 = "do not try to" nocase
    condition:
        filesize < 512KB and any of ($a*) and any of ($p*) and 2 of ($c*)
}

rule Ghost_Ransomware_Binary_Capabilities : ransomware
{
    meta:
        description = "Executable combining bulk crypto APIs, recovery inhibition and document-extension targeting"
        severity = "critical"
        mitre = "T1486 - Data Encrypted for Impact"
    strings:
        $c1 = "CryptEncrypt"
        $c2 = "BCryptEncrypt"
        $c3 = "CryptGenKey"
        $c4 = "chacha" nocase
        $c5 = "Salsa20" nocase
        $k1 = "vssadmin" nocase
        $k2 = "shadowcopy" nocase
        $k3 = "recoveryenabled" nocase
        $k4 = "wbadmin" nocase
        $e1 = ".docx" nocase
        $e2 = ".xlsx" nocase
        $e3 = ".pdf" nocase
        $e4 = ".sql" nocase
        $e5 = ".jpg" nocase
        $e6 = ".pptx" nocase
        $e7 = ".mdb" nocase
        $e8 = ".backup" nocase
    condition:
        (Ghost_Is_PE or Ghost_Is_ELF) and any of ($c*) and any of ($k*) and 5 of ($e*)
}

rule Ghost_UPX_Tampered_Header : packer evasion
{
    meta:
        description = "UPX-packed executable whose UPX! magic was removed to defeat unpackers"
        severity = "medium"
        verdict = "alert_only"
        mitre = "T1027.002 - Software Packing"
    strings:
        $s0 = "UPX0"
        $s1 = "UPX1"
        $magic = "UPX!"
    condition:
        Ghost_Is_PE and $s0 and $s1 and not $magic
}

rule Ghost_Tiny_Downloader_Executable : downloader
{
    meta:
        description = "Small executable that downloads a remote file and executes it"
        severity = "medium"
        verdict = "alert_only"
        mitre = "T1105 - Ingress Tool Transfer"
    strings:
        $d1 = "URLDownloadToFile"
        $d2 = "InternetReadFile"
        $d3 = "WinHttpReadData"
        $x1 = "ShellExecute"
        $x2 = "WinExec"
        $x3 = "CreateProcess"
        $u = /https?:\/\/[a-zA-Z0-9.\-]{4,64}\/[\x21-\x7e]{1,128}\.(exe|dll|scr|ps1|bin|dat)/ nocase
    condition:
        Ghost_Is_PE and filesize < 200KB and any of ($d*) and any of ($x*) and $u
}

rule Ghost_Mirai_Gafgyt_Botnet : linux botnet
{
    meta:
        description = "Mirai / Gafgyt IoT botnet artefacts in ELF binary"
        severity = "high"
        mitre = "T1498 - Network Denial of Service"
    strings:
        $a1 = "/bin/busybox" nocase
        $a2 = "/dev/watchdog"
        $a3 = "TSource Engine Query"
        $a4 = "POST /cdn-cgi/"
        $a5 = "LZRD" fullword
        $a6 = "attack_udp" nocase
        $a7 = "/proc/net/tcp"
        $a8 = "HTTPFLOOD" nocase
        $a9 = "killall -9" nocase
    condition:
        Ghost_Is_ELF and 3 of them
}

rule Ghost_BYOVD_Vulnerable_Driver_Loader : byovd privilege_escalation
{
    meta:
        description = "User-mode loader opening device handles of known abused vulnerable drivers (BYOVD)"
        severity = "high"
        mitre = "T1068 - Exploitation for Privilege Escalation"
    strings:
        $d1 = "\\\\.\\RTCore64" ascii wide nocase
        $d2 = "\\\\.\\DBUtil_2_3" ascii wide nocase
        $d3 = "\\\\.\\PROCEXP152" ascii wide nocase
        $d4 = "\\\\.\\mhyprot2" ascii wide nocase
        $d5 = "\\\\.\\gdrv" ascii wide nocase
        $d6 = "\\\\.\\ZemanaAntiMalware" ascii wide nocase
        $d7 = "\\\\.\\aswSP_Avar" ascii wide nocase
        $d8 = "\\\\.\\Truesight" ascii wide nocase
        $io = "DeviceIoControl"
    condition:
        Ghost_Is_PE and $io and any of ($d*)
}

rule Ghost_EDR_AV_Killer : defense_evasion
{
    meta:
        description = "Binary enumerating and terminating many security product processes (EDR killer)"
        severity = "critical"
        mitre = "T1562.001 - Disable or Modify Tools"
    strings:
        $p1 = "MsMpEng.exe" ascii wide nocase
        $p2 = "SentinelAgent.exe" ascii wide nocase
        $p3 = "CSFalconService.exe" ascii wide nocase
        $p4 = "MsSense.exe" ascii wide nocase
        $p5 = "cb.exe" ascii wide nocase fullword
        $p6 = "elastic-endpoint.exe" ascii wide nocase
        $p7 = "ekrn.exe" ascii wide nocase
        $p8 = "avp.exe" ascii wide nocase fullword
        $p9 = "bdagent.exe" ascii wide nocase
        $p10 = "SophosHealth.exe" ascii wide nocase
        $p11 = "ghost-defender" ascii wide nocase
        $t1 = "TerminateProcess"
        $t2 = "NtTerminateProcess"
        $t3 = "taskkill" ascii wide nocase
    condition:
        5 of ($p*) and any of ($t*)
}
