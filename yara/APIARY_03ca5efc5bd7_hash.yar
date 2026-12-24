import "hash"

rule APIARY_03ca5efc5bd7_hash
{
    meta:
        description = "Exact-file rule for one captured ELF sample, matched by its SHA-256."
        date = "2026-12-01"
        evidence = "sample-analysis"
        author = "APIARY"
        license = "DRL-1.1"
        sample_sha256 = "03ca5efc5bd749a12dbe497af55ca2d7a88c8a93e5e4579268487059e3cdc3cc"

    condition:
        hash.sha256(0, filesize) == "03ca5efc5bd749a12dbe497af55ca2d7a88c8a93e5e4579268487059e3cdc3cc"
}
