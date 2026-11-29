import "hash"

rule FortiBleed_FortigateSniffer
{
    meta:
        description = "Go tool that runs FortiOS 'diagnose sniffer packet' over SSH (FortiBleed FortigateSniffer) or the published fg_sniffer_linux_amd64 sample"
        author = "insomnisec"
        date = "2026-11-29"
        reference = "https://socradar.io/wp-content/uploads/2026/06/Dismantling-FortiBleed.pdf"

    strings:
        $go1   = "Go build ID:" ascii
        $go2   = "runtime.gopanic" ascii
        $ssh   = "golang.org/x/crypto/ssh" ascii
        $cmd   = "diagnose sniffer packet" ascii nocase
        $fg1   = "FortiGate" ascii nocase
        $fg2   = "fg_sniffer" ascii nocase
        $fg3   = "sniftran" ascii nocase

    condition:
        hash.sha256(0, filesize) == "4d0b62d3162d4be391e3ba1e191dad28e5e5d5b161cfdef60eeb4361a92d8413"
        or (
            filesize < 30MB
            and uint32(0) == 0x464c457f
            and any of ($go*)
            and $ssh and $cmd
            and any of ($fg*)
        )
}
