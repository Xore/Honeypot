import "hash"

rule APIARY_sample_6b465dc7cc21
{
    meta:
        description = "Exact-file rule for one captured Windows DLL, matched by its SHA-256."
        date = "2026-08-02"
        evidence = "sample-analysis"
        author = "APIARY"
        license = "DRL-1.1"
        sample_sha256 = "6b465dc7cc21ba92d848425f8eabae3dc9f72d873d92a7b18639fd79814c7b1b"

    condition:
        hash.sha256(0, filesize) == "6b465dc7cc21ba92d848425f8eabae3dc9f72d873d92a7b18639fd79814c7b1b"
}
