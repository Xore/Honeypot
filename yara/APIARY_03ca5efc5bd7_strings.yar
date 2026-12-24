rule APIARY_03ca5efc5bd7_strings
{
    meta:
        description = "Strings rule for one captured ELF sample; its strings were in no file of the clean reference set."
        date = "2026-12-01"
        evidence = "sample-analysis"
        author = "APIARY"
        license = "DRL-1.1"
        sample_sha256 = "03ca5efc5bd749a12dbe497af55ca2d7a88c8a93e5e4579268487059e3cdc3cc"

    strings:
        $a0 = "ru}4ogP[d{" ascii
        $a1 = ";+cdHNp'" ascii
        $a2 = "CH&J\"'$Q" ascii
    condition:
        uint32(0) == 0x464c457f and filesize <= 1048576 and 3 of ($a*)
}
