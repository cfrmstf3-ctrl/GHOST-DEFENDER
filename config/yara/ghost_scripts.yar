/*
    GHOST DEFENDER — Script, Webshell & Living-off-the-Land Rules (YARA-lite subset)
    These rules also run against the de-obfuscated / Base64-decoded script layer.
*/

rule Ghost_PS_EncodedCommand_Cradle : powershell
{
    meta:
        description = "Base64 UTF-16LE (-EncodedCommand) PowerShell download/execute keywords"
        severity = "high"
        mitre = "T1059.001 - PowerShell"
    strings:
        $ds1 = "RABvAHcAbgBsAG8AYQBkAFMAdAByAGkAbgBn"
        $ds2 = "QAbwB3AG4AbABvAGEAZABTAHQAcgBpAG4AZw"
        $ds3 = "EAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcA"
        $ie1 = "SQBuAHYAbwBrAGUALQBFAHgAcAByAGUAcwBzAGkAbwBu"
        $ie2 = "kAbgB2AG8AawBlAC0ARQB4AHAAcgBlAHMAcwBpAG8Abg"
        $ie3 = "JAG4AdgBvAGsAZQAtAEUAeABwAHIAZQBzAHMAaQBvAG4A"
        $wc1 = "TgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdA"
        $wc2 = "4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQA"
        $wc3 = "OAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0A"
        $fb1 = "RgByAG8AbQBCAGEAcwBlADYANABTAHQAcgBpAG4AZw"
        $fb2 = "YAcgBvAG0AQgBhAHMAZQA2ADQAUwB0AHIAaQBuAGcA"
        $fb3 = "GAHIAbwBtAEIAYQBzAGUANgA0AFMAdAByAGkAbgBn"
        $iw1 = "SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0"
        $iw2 = "kAbgB2AG8AawBlAC0AVwBlAGIAUgBlAHEAdQBlAHMAdA"
        $iw3 = "JAG4AdgBvAGsAZQAtAFcAZQBiAFIAZQBxAHUAZQBzAHQA"
        $df1 = "RABvAHcAbgBsAG8AYQBkAEYAaQBsAGUA"
        $df2 = "QAbwB3AG4AbABvAGEAZABGAGkAbABl"
        $df3 = "EAG8AdwBuAGwAbwBhAGQARgBpAGwAZQ"
    condition:
        2 of them
}

rule Ghost_PS_Shellcode_Runner : powershell shellcode
{
    meta:
        description = "PowerShell in-memory shellcode runner (VirtualAlloc + delegate/thread invocation)"
        severity = "critical"
        mitre = "T1055 - Process Injection"
    strings:
        $va = "VirtualAlloc" nocase
        $d1 = "GetDelegateForFunctionPointer" nocase
        $d2 = "CreateThread" nocase
        $d3 = "Marshal]::Copy" nocase
        $b1 = "[Byte[]]" nocase
        $b2 = /0x[0-9a-f]{2},0x[0-9a-f]{2},0x[0-9a-f]{2},0x[0-9a-f]{2},0x[0-9a-f]{2}/ nocase
        $b3 = "FromBase64String" nocase
    condition:
        $va and 2 of ($d*) and any of ($b*)
}

rule Ghost_PS_Defender_Tampering : powershell defense_evasion
{
    meta:
        description = "Disables Microsoft Defender protections or adds broad exclusions"
        severity = "high"
        mitre = "T1562.001 - Disable or Modify Tools"
    strings:
        $set = "Set-MpPreference" nocase
        $add = "Add-MpPreference" nocase
        $o1 = "DisableRealtimeMonitoring" nocase
        $o2 = "DisableBehaviorMonitoring" nocase
        $o3 = "DisableIOAVProtection" nocase
        $o4 = "DisableScriptScanning" nocase
        $o5 = "DisableBlockAtFirstSeen" nocase
        $x1 = "ExclusionPath" nocase
        $x2 = "ExclusionProcess" nocase
        $x3 = "ExclusionExtension" nocase
        $reg = "DisableAntiSpyware" nocase
    condition:
        ($set and any of ($o*)) or ($add and any of ($x*)) or $reg
}

rule Ghost_PS_Offensive_Framework : powershell hacktool
{
    meta:
        description = "PowerSploit / Empire / Nishang offensive PowerShell cmdlets"
        severity = "high"
        mitre = "T1059.001 - PowerShell"
    strings:
        $a1 = "Invoke-Mimikatz" nocase
        $a2 = "Invoke-ReflectivePEInjection" nocase
        $a3 = "Invoke-Shellcode" nocase
        $a4 = "Invoke-Kerberoast" nocase
        $a5 = "Invoke-TokenManipulation" nocase
        $a6 = "Get-GPPPassword" nocase
        $a7 = "Invoke-PowerShellTcp" nocase
        $a8 = "Invoke-DCSync" nocase
        $a9 = "Invoke-SMBExec" nocase
        $a10 = "Invoke-Bloodhound" nocase
        $a11 = "PowerUp.ps1" nocase
        $a12 = "Find-AVSignature" nocase
    condition:
        any of them
}

rule Ghost_HTA_Script_Execution : hta
{
    meta:
        description = "HTML Application (HTA) launching shell commands"
        severity = "high"
        mitre = "T1218.005 - Mshta"
    strings:
        $hta = "<hta:application" nocase
        $x1 = "WScript.Shell" nocase
        $x2 = "powershell" nocase
        $x3 = "Shell.Application" nocase
        $x4 = "cmd.exe" nocase
    condition:
        $hta and any of ($x*)
}

rule Ghost_VBA_AutoExec_Shell : macro office
{
    meta:
        description = "VBA macro auto-executes and spawns a shell / downloads content"
        severity = "high"
        mitre = "T1204.002 - Malicious File"
    strings:
        $auto = /\b(Private\s+|Public\s+)?(Sub|Function)\s+(AutoOpen|Auto_Open|AutoExec|Document_Open|Document_Close|Workbook_Open|Workbook_Activate)\s*\(/ nocase
        $x1 = "Shell(" nocase
        $x2 = "WScript.Shell" nocase
        $x3 = ".ShellExecute" nocase
        $x4 = "URLDownloadToFile" nocase
        $x5 = "MSXML2.XMLHTTP" nocase
        $x6 = "powershell" nocase
        $x7 = "CallByName" nocase
    condition:
        $auto and any of ($x*)
}

rule Ghost_Batch_Security_Disable : batch defense_evasion
{
    meta:
        description = "Batch/CMD commands disabling firewall, Defender service or recovery"
        severity = "high"
        mitre = "T1562 - Impair Defenses"
    strings:
        $a1 = "advfirewall set allprofiles state off" nocase
        $a2 = "sc stop WinDefend" nocase
        $a3 = "sc config WinDefend start= disabled" nocase
        $a4 = "net stop \"Windows Defender" nocase
        $a5 = "Windows Defender\" /v DisableAntiSpyware" nocase
        $a6 = "wevtutil cl" nocase
        $a7 = "fsutil usn deletejournal" nocase
    condition:
        any of them
}

rule Ghost_LSASS_Dump_Command : credential_access
{
    meta:
        description = "Command line dumping LSASS memory (procdump / comsvcs MiniDump)"
        severity = "critical"
        mitre = "T1003.001 - LSASS Memory"
    strings:
        $l = "lsass" nocase
        $p1 = "procdump" nocase
        $p2 = "comsvcs" nocase
        $p3 = "MiniDump" nocase
        $p4 = "Out-Minidump" nocase
        $p5 = "nanodump" nocase
    condition:
        $l and 2 of ($p*)
}

rule Ghost_Webshell_PHP_Request_Exec : webshell php
{
    meta:
        description = "PHP webshell executing attacker-controlled request parameters"
        severity = "critical"
        mitre = "T1505.003 - Web Shell"
    strings:
        $php = "<?php" nocase
        $short = "<?=" nocase
        $exec = /(eval|assert|system|passthru|shell_exec|exec|popen|proc_open|pcntl_exec)\s*\(\s*(@\s*)?\$_(GET|POST|REQUEST|COOKIE|SERVER)/ nocase
        $cb = /(call_user_func|array_map|usort)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase
    condition:
        ($php or $short) and ($exec or $cb)
}

rule Ghost_Webshell_PHP_Obfuscated_Eval : webshell php
{
    meta:
        description = "PHP eval of decoded/decompressed payload (obfuscated webshell / backdoor)"
        severity = "high"
        mitre = "T1505.003 - Web Shell"
    strings:
        $php = "<?php" nocase
        $e = /(eval|assert)\s*\(\s*(@\s*)?(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin)\s*\(/ nocase
        $pr = /preg_replace\s*\(\s*['"].{1,64}\/e['"]/ nocase
    condition:
        $php and ($e or $pr)
}

rule Ghost_Webshell_ASPX_JSP : webshell
{
    meta:
        description = "ASP.NET / JSP webshell spawning OS commands from HTTP request input"
        severity = "critical"
        mitre = "T1505.003 - Web Shell"
    strings:
        $asp = "<%@ Page" nocase
        $asp_exec1 = "Process.Start" nocase
        $asp_exec2 = "ProcessStartInfo" nocase
        $asp_req = /Request(\.Form|\.QueryString|\.Params)?\s*\[/ nocase
        $jsp = /Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter/ nocase
        $jsp2 = /new\s+ProcessBuilder\s*\(.{0,40}request\.getParameter/ nocase
    condition:
        ($asp and any of ($asp_exec*) and $asp_req) or $jsp or $jsp2
}

rule Ghost_Python_Exec_Encoded_Payload : python
{
    meta:
        description = "Python executes a decoded/decompressed/unmarshalled payload"
        severity = "high"
        mitre = "T1027 - Obfuscated Files or Information"
    strings:
        $e = /exec\s*\(\s*(__import__\(['"](base64|zlib|marshal|codecs)['"]\)\.|base64\.|zlib\.|marshal\.|codecs\.)(b64decode|b32decode|decompress|loads|decode)/ nocase
    condition:
        $e
}

rule Ghost_Linux_Cron_Persistence_Revshell : linux persistence
{
    meta:
        description = "Crontab persistence entry spawning a network reverse shell / downloader"
        severity = "high"
        mitre = "T1053.003 - Cron"
    strings:
        $cron1 = "crontab" nocase
        $cron2 = "/etc/cron" nocase
        $cron3 = "/var/spool/cron" nocase
        $n1 = "/dev/tcp/"
        $n2 = /(curl|wget)\s+[^\n]{0,200}\|\s*(ba)?sh/
        $n3 = "nc -e" nocase
    condition:
        any of ($cron*) and any of ($n*)
}

rule Ghost_Linux_SSH_Key_Implant : linux persistence
{
    meta:
        description = "Script appends an attacker SSH key to authorized_keys and locks it"
        severity = "medium"
        verdict = "alert_only"
        mitre = "T1098.004 - SSH Authorized Keys"
    strings:
        $ak = /(>>|tee -a)\s*[^\n]{0,64}authorized_keys/
        $k1 = "ssh-rsa AAAA"
        $k2 = "ssh-ed25519 AAAA"
        $lock = "chattr +i" nocase
    condition:
        $ak and any of ($k*) and $lock
}

rule Ghost_Linux_Anti_Forensics : linux defense_evasion
{
    meta:
        description = "Shell history wiping combined with log destruction"
        severity = "medium"
        mitre = "T1070 - Indicator Removal"
    strings:
        $h1 = "history -c"
        $h2 = "unset HISTFILE"
        $h3 = "HISTFILE=/dev/null"
        $h4 = "export HISTSIZE=0"
        $l1 = "rm -rf /var/log"
        $l2 = /shred\s+[^\n]{0,40}\/var\/log/
        $l3 = "> /var/log/auth.log"
        $l4 = "journalctl --vacuum" nocase
    condition:
        any of ($h*) and any of ($l*)
}

rule Ghost_Cloud_Cryptojacker_Toolkit : linux miner
{
    meta:
        description = "Kinsing / TeamTNT style container & cloud cryptojacking toolkit"
        severity = "high"
        mitre = "T1496 - Resource Hijacking"
    strings:
        $a1 = "kinsing" nocase
        $a2 = "kdevtmpfsi" nocase
        $a3 = "TeamTNT" nocase
        $a4 = "masscan" nocase
        $a5 = "docker.sock" nocase
        $a6 = "/root/.aws/credentials"
        $a7 = "xmrig" nocase
        $a8 = "pkill -f" nocase
        $a9 = "ufw disable" nocase
    condition:
        3 of them
}
