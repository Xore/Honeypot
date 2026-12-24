rule APIARY_Script_Network_Downloader
{
    meta:
        description = "A script that downloads further content with curl, wget, Invoke-WebRequest or a .NET web client."
        date = "2026-07-26"
        evidence = "behaviour-pattern"
        author = "APIARY"
        license = "DRL-1.1"

    strings:
        $curl = /curl[ \t]+(-[^\r\n ]+[ \t]+)*https?:\/\// nocase
        $wget = /wget[ \t]+(-[^\r\n ]+[ \t]+)*https?:\/\// nocase
        $iwr = "Invoke-WebRequest" nocase
        $webclient = "DownloadString(" nocase
    condition:
        any of them
}
