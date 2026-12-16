use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    Hashes,
    Domains,
    Ips,
    Yara,
    Urls,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedDescriptor {
    pub id: String,
    pub name: String,
    pub kind: FeedKind,
    pub url: String,
    pub source_org: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedSyncStatus {
    pub id: String,
    pub name: String,
    pub ok: bool,
    pub entries_added: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedUpdateReport {
    pub updated_at: String,
    pub total_hashes: usize,
    pub total_domains: usize,
    pub total_ips: usize,
    pub yara_files_saved: usize,
    pub feed_results: Vec<FeedSyncStatus>,
}

pub fn default_verified_feeds() -> Vec<FeedDescriptor> {
    vec![
        // ─── Хэши (SHA-256 / MD5) ────────────────────────────────────────────────
        FeedDescriptor {
            id: "neo23x0_hashes".into(),
            name: "Neo23x0 Signature-Base Hash IOCs".into(),
            kind: FeedKind::Hashes,
            url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt".into(),
            source_org: "Florian Roth / Neo23x0".into(),
        },
        FeedDescriptor {
            id: "romainmarcoux_sha256".into(),
            name: "Malicious-Hash Hourly SHA-256 (~70k)".into(),
            kind: FeedKind::Hashes,
            url: "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt".into(),
            source_org: "romainmarcoux / MalwareBazaar".into(),
        },
        FeedDescriptor {
            id: "romainmarcoux_md5".into(),
            name: "Malicious-Hash Hourly MD5".into(),
            kind: FeedKind::Hashes,
            url: "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-md5-aa.txt".into(),
            source_org: "romainmarcoux / MalwareBazaar".into(),
        },
        // ─── Домены и Фишинг URL ─────────────────────────────────────────────────
        FeedDescriptor {
            id: "neo23x0_c2".into(),
            name: "Neo23x0 C2 Domain/IP IOCs".into(),
            kind: FeedKind::Domains,
            url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt".into(),
            source_org: "Florian Roth / Neo23x0".into(),
        },
        FeedDescriptor {
            id: "hagezi_tif_mini".into(),
            name: "HaGeZi Threat Intelligence Feeds (Mini)".into(),
            kind: FeedKind::Domains,
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt".into(),
            source_org: "HaGeZi".into(),
        },
        FeedDescriptor {
            id: "urlhaus_domains".into(),
            name: "URLhaus Online Malware Domains".into(),
            kind: FeedKind::Domains,
            url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt".into(),
            source_org: "Malware-Filter / URLhaus".into(),
        },
        FeedDescriptor {
            id: "phishing_domains".into(),
            name: "Phishing Army / Malware-Filter Domains".into(),
            kind: FeedKind::Domains,
            url: "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt".into(),
            source_org: "Malware-Filter".into(),
        },
        FeedDescriptor {
            id: "phishing_db_active".into(),
            name: "Phishing.Database Active Domains".into(),
            kind: FeedKind::Domains,
            url: "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt".into(),
            source_org: "Phishing.Database".into(),
        },
        FeedDescriptor {
            id: "blackbook_domains".into(),
            name: "stamparm Blackbook Malware Domains".into(),
            kind: FeedKind::Domains,
            url: "https://raw.githubusercontent.com/stamparm/blackbook/master/blackbook.txt".into(),
            source_org: "stamparm / Blackbook".into(),
        },
        FeedDescriptor {
            id: "openphish".into(),
            name: "OpenPhish Live Phishing Feed".into(),
            kind: FeedKind::Urls,
            url: "https://openphish.com/feed.txt".into(),
            source_org: "OpenPhish".into(),
        },
        // ─── C2 и Вредоносные IP ────────────────────────────────────────────────
        FeedDescriptor {
            id: "feodo_c2_ips".into(),
            name: "abuse.ch FeodoTracker Botnet C2 IPs".into(),
            kind: FeedKind::Ips,
            url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt".into(),
            source_org: "abuse.ch".into(),
        },
        FeedDescriptor {
            id: "emerging_threats_ips".into(),
            name: "Emerging Threats Compromised IPs".into(),
            kind: FeedKind::Ips,
            url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt".into(),
            source_org: "Proofpoint / Emerging Threats".into(),
        },
        FeedDescriptor {
            id: "binarydefense_banlist".into(),
            name: "Binary Defense Artillery Banlist IPs".into(),
            kind: FeedKind::Ips,
            url: "https://www.binarydefense.com/banlist.txt".into(),
            source_org: "Binary Defense".into(),
        },
        FeedDescriptor {
            id: "greensnow_ips".into(),
            name: "GreenSnow Attack & BruteForce IPs".into(),
            kind: FeedKind::Ips,
            url: "https://blocklist.greensnow.co/greensnow.txt".into(),
            source_org: "GreenSnow".into(),
        },
        FeedDescriptor {
            id: "ipsum_l3".into(),
            name: "IPsum Level-3 Threat IPs".into(),
            kind: FeedKind::Ips,
            url: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt".into(),
            source_org: "stamparm / IPsum".into(),
        },
        FeedDescriptor {
            id: "cins_badguys".into(),
            name: "CINS Army Malicious IPs".into(),
            kind: FeedKind::Ips,
            url: "https://cinsscore.com/list/ci-badguys.txt".into(),
            source_org: "CINS Score".into(),
        },
        // ─── YARA-правила (ReversingLabs + Neo23x0) ───────────────────────────────
        FeedDescriptor {
            id: "neo23x0_webshells".into(),
            name: "Neo23x0 Webshell YARA Rules".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_webshells.yar".into(),
            source_org: "Florian Roth / Neo23x0".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_lockbit".into(),
            name: "ReversingLabs LockBit Ransomware YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/ransomware/Win32.Ransomware.LockBit.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_stealc".into(),
            name: "ReversingLabs StealC Infostealer YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/infostealer/Win32.Infostealer.StealC.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_lumar".into(),
            name: "ReversingLabs Lumar/Lumma Infostealer YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/infostealer/Win32.Infostealer.LumarStealer.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_skuld".into(),
            name: "ReversingLabs Skuld Infostealer YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/infostealer/Win64.Infostealer.Skuld.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_asyncrat".into(),
            name: "ReversingLabs AsyncRAT Backdoor YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/backdoor/ByteCode.MSIL.Backdoor.AsyncRAT.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_njrat".into(),
            name: "ReversingLabs NjRAT Backdoor YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/backdoor/ByteCode.MSIL.Backdoor.NjRAT.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_limerat".into(),
            name: "ReversingLabs LimeRAT Backdoor YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/backdoor/ByteCode.MSIL.Backdoor.LimeRAT.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_emotet".into(),
            name: "ReversingLabs Emotet Trojan YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/trojan/Win32.Trojan.Emotet.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_trickbot".into(),
            name: "ReversingLabs TrickBot Trojan YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/trojan/Win32.Trojan.TrickBot.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_caddywiper".into(),
            name: "ReversingLabs CaddyWiper Trojan YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/trojan/Win32.Trojan.CaddyWiper.yara".into(),
            source_org: "ReversingLabs".into(),
        },
        FeedDescriptor {
            id: "reversinglabs_hermeticwiper".into(),
            name: "ReversingLabs HermeticWiper Trojan YARA".into(),
            kind: FeedKind::Yara,
            url: "https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/develop/yara/trojan/Win32.Trojan.HermeticWiper.yara".into(),
            source_org: "ReversingLabs".into(),
        },
    ]
}
