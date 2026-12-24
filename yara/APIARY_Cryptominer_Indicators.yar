rule APIARY_Cryptominer_Indicators
{
    meta:
        description = "Marks of a cryptocurrency miner: its name, the stratum protocol or a well-known mining pool."
        date = "2026-07-26"
        evidence = "behaviour-pattern"
        author = "APIARY"
        license = "DRL-1.1"

    strings:
        $xmrig = "xmrig" nocase
        $stratum = "stratum+tcp://" nocase
        $pool = /pool\.(minexmr|supportxmr|nanopool|2miners)\./ nocase
    condition:
        any of them
}
