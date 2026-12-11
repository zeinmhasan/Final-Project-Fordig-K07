// FIXTURE: contoh format rules.yar (PEMBAGIAN_TUGAS.md §4.6), bukan hasil analisis asli
import "hash"

rule FakeBank_C2_Strings
{
    meta:
        author = "apk-triage-sandbox"
        date = "2026-12-11"
        sample_sha256 = "5d41402abc4b2a76b9719d911017c5925d41402abc4b2a76b9719d911017c592"
        description = "String unik dari sampel fixture com.example.fakebank"

    strings:
        $c2 = "evil-c2.example/gate.php" ascii wide
        $tg = "AAFakeTokenForFixture" ascii wide
        $pkg = "com/example/fakebank" ascii

    condition:
        uint32(0) == 0x04034b50 and 2 of them
}

rule FakeBank_Hash
{
    meta:
        author = "apk-triage-sandbox"
        date = "2026-12-11"
        sample_sha256 = "5d41402abc4b2a76b9719d911017c5925d41402abc4b2a76b9719d911017c592"
        description = "Match persis berdasarkan SHA-256 sampel"

    condition:
        hash.sha256(0, filesize) == "5d41402abc4b2a76b9719d911017c5925d41402abc4b2a76b9719d911017c592"
}
