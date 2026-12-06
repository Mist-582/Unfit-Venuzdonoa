# Unfit Venuzdonoa Architecture

## Crate Layout

| Crate | Responsibility |
|-------|----------------|
| `engine-asm` | x86_64 inline assembly (`core::arch::asm!`) 4-way unrolled byte histogramming, Shannon entropy, FNV-1a rolling hash, and AVX2 differential single-byte XOR obfuscation scanner. |
| `threat-db` | Concurrent sync of verified open threat feeds (Neo23x0, HaGeZi, URLhaus, OpenPhish, FeodoTracker, IPsum, CINS, ReversingLabs), low-RAM 64-bit domain hash index, optional Cloud lookup (Kaspersky OpenTIP, VirusTotal, MalwareBazaar), and GitHub/custom self-updater. |
| `engine-core` | Multi-engine scanner (`memmap2` + `rayon` Eco-Core + `boreal` YARA + `goblin` PE/ELF + 28-feature AI model), Real-Time `notify` Shield, Ransomware Canary Shield, Process Guard, Network & Hosts Web Shield, AES-256-GCM `.uvq` Quarantine Vault, Autoruns, USB scanner, DoD 5220.22-M Shredder, Privacy Cleaner. |
| `unfit-cli` | Headless low-RAM CLI scanner, updater, benchmark, and EICAR self-test. |
| `src-tauri` | Tauri v2 desktop backend, system tray, and event stream. |
| `ui` | React 19 + TypeScript + Tailwind v4 frontend with 4 switchable themes. |
