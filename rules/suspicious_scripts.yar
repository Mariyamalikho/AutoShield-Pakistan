/*
 * AutoShield Pakistan — Suspicious Script Indicator Rules
 * Static pattern indicators for obfuscated or high-risk administrative scripts.
 */

rule PowerShell_Encoded_Command_Indicator
{
    meta:
        description = "Detects Base64-encoded PowerShell execution flags or dynamic invocation helpers"
        severity = "HIGH"
        category = "suspicious_scripts"
        author = "AutoShield Pakistan"

    strings:
        $ps1 = "-EncodedCommand" nocase ascii
        $ps2 = "FromBase64String" nocase ascii
        $ps3 = "Invoke-Expression" nocase ascii
        $ps4 = "DownloadString(" nocase ascii

    condition:
        any of them
}

rule Script_Obfuscation_Eval_AtOb
{
    meta:
        description = "Detects common JavaScript or VBScript dynamic payload decoding indicators"
        severity = "MEDIUM"
        category = "suspicious_scripts"
        author = "AutoShield Pakistan"

    strings:
        $js1 = "eval(atob(" nocase ascii
        $js2 = "Function(atob(" nocase ascii
        $vbs1 = "CreateObject(\"WScript.Shell\")" nocase ascii
        $vbs2 = "ActiveXObject(\"WScript.Shell\")" nocase ascii

    condition:
        any of them
}

rule Unix_Interactive_Socket_Shell_Pattern
{
    meta:
        description = "Detects common Unix shell network redirection patterns in scripts"
        severity = "HIGH"
        category = "suspicious_scripts"
        author = "AutoShield Pakistan"

    strings:
        $bash_tcp = "/dev/tcp/" ascii
        $nc_exec = "nc -e /bin/" ascii
        $py_pty = "pty.spawn(\"/bin/" ascii

    condition:
        any of them
}
