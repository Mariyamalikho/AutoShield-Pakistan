/*
 * AutoShield Pakistan — Safe Educational & Verification Demo Rules
 * Contains harmless test signatures for verifying static YARA detection
 * without handling actual malware samples.
 */

rule EICAR_Standard_AV_Test_String
{
    meta:
        description = "Detects the standard harmless EICAR antivirus test string"
        severity = "LOW"
        category = "educational_demo"
        author = "AutoShield Pakistan"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii

    condition:
        $eicar
}

rule AutoShield_Safe_Demo_Indicator
{
    meta:
        description = "Harmless educational marker string for demonstrating AutoShield static inspection"
        severity = "LOW"
        category = "educational_demo"
        author = "AutoShield Pakistan"

    strings:
        $marker = "AUTOSHIELD_DEMO_INDICATOR_2026" ascii

    condition:
        $marker
}
