/*
 * AutoShield Pakistan — Suspicious File Indicator Rules
 * Static indicators only. Matches highlight artifacts requiring analyst review
 * and do not by themselves confirm malicious infection.
 */

rule Suspicious_Macro_AutoOpen_Indicator
{
    meta:
        description = "Detects legacy office macro auto-execution keywords paired with shell execution objects"
        severity = "HIGH"
        category = "suspicious_files"
        author = "AutoShield Pakistan"

    strings:
        $auto1 = "AutoOpen" nocase ascii
        $auto2 = "Document_Open" nocase ascii
        $auto3 = "Workbook_Open" nocase ascii
        $shell = "WScript.Shell" nocase ascii

    condition:
        ($auto1 or $auto2 or $auto3) and $shell
}

rule Suspicious_LivingOffTheLand_Downloader
{
    meta:
        description = "Detects common Windows living-off-the-land download utility invocations inside static files"
        severity = "HIGH"
        category = "suspicious_files"
        author = "AutoShield Pakistan"

    strings:
        $cert1 = "certutil" nocase ascii
        $cert2 = "-urlcache" nocase ascii
        $bits1 = "bitsadmin" nocase ascii
        $bits2 = "/transfer" nocase ascii

    condition:
        ($cert1 and $cert2) or ($bits1 and $bits2)
}

rule Embedded_PE_Header_Marker
{
    meta:
        description = "Detects Windows PE executable header magic bytes and DOS stub text"
        severity = "MEDIUM"
        category = "suspicious_files"
        author = "AutoShield Pakistan"

    strings:
        $mz = { 4D 5A }
        $stub = "This program cannot be run in DOS mode" ascii

    condition:
        $mz and $stub
}
