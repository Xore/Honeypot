import "hash"

/* Generated for payload 03ca5efc5bd749a12dbe497af55ca2d7a88c8a93e5e4579268487059e3cdc3cc (family: unknown).
 * Strings rule: sample strings that no file in the benign reference set contains.
 * Hash rule: the exact file. Validated before commit: compiles, matches the sample,
 * and the strings rule has zero hits across the benign reference set. */
rule apiary_03ca5efc5bd7_strings {
    meta:
        sha256 = "03ca5efc5bd749a12dbe497af55ca2d7a88c8a93e5e4579268487059e3cdc3cc"
        family = "unknown"
        method = "strings"
    strings:
        $a0 = "ru}4ogP[d{" ascii
        $a1 = ";+cdHNp'" ascii
        $a2 = "CH&J\"'$Q" ascii
    condition:
        uint32(0) == 0x464c457f and filesize <= 1048576 and 3 of ($a*)
}

rule apiary_03ca5efc5bd7_hash {
    meta:
        sha256 = "03ca5efc5bd749a12dbe497af55ca2d7a88c8a93e5e4579268487059e3cdc3cc"
        family = "unknown"
        method = "hash"
    condition:
        hash.sha256(0, filesize) == "03ca5efc5bd749a12dbe497af55ca2d7a88c8a93e5e4579268487059e3cdc3cc"
}
