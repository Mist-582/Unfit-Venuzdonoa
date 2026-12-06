<div align="center">

# ⚔️ Unfit Venuzdonoa (Венозднор)

**Мощный антивирусный и EDR-комплекс нового поколения на Rust + x86_64 Assembly + AVX2 SIMD + Tauri v2**

[![Rust](https://img.shields.io/badge/Core-Rust%20%2B%20x86__64%20ASM-e11d48?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/Desktop-Tauri%20v2%20%2B%20React-8b5cf6?style=for-the-badge&logo=tauri)](https://tauri.app/)
[![YARA](https://img.shields.io/badge/YARA-Boreal%20Pure%20Rust-10b981?style=for-the-badge)](https://github.com/vthib/boreal)
[![License](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)

*Автор: [Mist-582 (The Lord of Darkness)](https://github.com/Mist-582)*

</div>

---

## 🔥 Ключевые возможности

- **Сверхбыстрое ядро (`Rust + x86_64 inline ASM + AVX2 SIMD`)**:
  - 4-канальный развернутый ассемблерный цикл гистограммы байтов и энтропии Шеннона (`core::arch::asm!`).
  - Однопроходный векторный **AVX2 дифференциальный XOR-сканер** (находит скрытые PE/PowerShell/HTTP нагрузки, зашифрованные однобайтным XOR, на скорости памяти).
  - **Eco-Core** для слабых ПК: лимит потоков, zero-copy `mmap`, компактный 64-битный хеш-индекс доменов (минимум RAM).
- **Многодвижковый сканер + ИИ (Zero-Day)**:
  1. **Hash DB**: мгновенный поиск SHA-256 и MD5.
  2. **YARA-Boreal**: чистый Rust-движок YARA правил (встроенные правила + живые правила из сети).
  3. **Goblin Static PE/ELF**: анализ секций RWX, пакеров (UPX/VMProtect/Themida), отсутствия цифровой подписи, аномальных оверлеев и подозрительных Win32 API (инжекция процессов, кейлоггеры, крипто-вымогатели).
  4. **AI Zero-Day Heuristics**: 28-признаковая нейроэвристическая модель с объяснением причин срабатывания.
- **Щиты реального времени и премиум-модули**:
  - **Real-Time File Shield**: фоновый мониторинг каталогов (`ReadDirectoryChangesW`) с работой в системном трее и автокарантином.
  - **Автосканер USB и съемных носителей**: мгновенная автоматическая проверка подключаемых флешек, SD-карт, внешних дисков и CD/DVD + автоматическое безопасное восстановление скрытых USB-червями файлов/папок без потери данных.
  - **Автовосстановление Windows (Без потерь)**: фоновый и по-угрозе ремонт поломок ОС — снимает блокировки Диспетчера задач/Regedit/CMD/Панели управления, чинит `Winlogon Shell`/`Userinit`, IFEO `Debugger`, ассоциацию `.exe`, файл `hosts` (сохраняя Web Shield) и системные файлы (`DISM` + `SFC`), не затрагивая личные файлы пользователя.
  - **Ransomware Canary Shield**: скрытые файлы-приманки в Documents/Desktop/Pictures для мгновенного перехвата шифровальщиков.
  - **Process & Network Guard**: мониторинг процессов с ИИ-оценкой риска (LOLBins/PowerShell), контроль TCP/UDP соединений против C2-баз, блокировка IP в Windows Firewall в 1 клик.
  - **Web Shield (Hosts)**: блокировка фишинговых и вредоносных доменов + проверка репутации URL.
  - **AES-256-GCM Quarantine Vault**: зашифрованное хранилище `.uvq` с восстановлением и безвозвратным удалением.
  - **Premium Toolkit**: Менеджер автозагрузки (Registry Run), сканер USB-носителей, **DoD 5220.22-M Шреддер файлов**, очистка мусора/приватности, облачная проверка хешей (**Kaspersky OpenTIP**, **VirusTotal v3**, **abuse.ch MalwareBazaar**).
- **4 темы оформления**:
  1. **Venuzdonoa** — меч, сокрушающий законы (Обсидиан + Багрянец + Фиолетовая магия Дельзогейда).
  2. **Delzogade Royal** — императорское золото и полночь.
  3. **Cyber Sentinel** — киберпанк-матрица.
  4. **Arctic Light** — чистая светлая тема.
- **Встроенный белый список для `Mist-582/Unfit-Zapret`**: пути, бинарники `winws.exe` / `winws2.exe` / `WinDivert64.sys` и SHA-256 релизов добавлены в исключения по умолчанию.

---

## 🏗 Архитектура

```mermaid
flowchart LR
    UI["React + Tailwind v4 UI (4 Themes)"] <-->|Tauri v2 IPC| Tauri["src-tauri"]
    Tauri --> Core["engine-core"]
    CLI["unfit-cli"] --> Core
    Core --> ASM["engine-asm (x86_64 ASM + AVX2)"]
    Core --> DB["threat-db (Live Feeds + Cloud + Updater)"]
    Core --> YARA["boreal YARA + goblin PE/ELF + AI"]
```

Подробнее в [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 🌐 Проверенные открытые базы угроз

| Источник | Тип IOC | Описание |
|----------|---------|----------|
| **Neo23x0 Signature-Base** | SHA256/MD5, C2, YARA | Хеши угроз, C2 домены и YARA правила Florian Roth |
| **HaGeZi TIF Mini** | Домены | Вредоносные и фишинговые домены |
| **Malware-Filter (URLhaus & Phishing)** | Домены | Активные площадки распространения вредоносного ПО |
| **OpenPhish** | URL | Живой фид фишинговых URL |
| **abuse.ch FeodoTracker** | IP | IP-адреса ботнет-C2 серверов |
| **IPsum & CINS Army** | IP | Агрегированные списки атакующих и C2 IP |
| **ReversingLabs YARA** | YARA | Детектирование современных вымогателей (LockBit и др.) |

Опционально в настройках можно указать свой API-ключ **Kaspersky OpenTIP**, **VirusTotal v3** или **MalwareBazaar** для облачной проверки хешей.

---

## 🚀 Сборка и запуск

### Требования
- Rust (`rustc` 1.85+), Node.js 20+, MSVC Build Tools + WebView2 (Windows)

### Команды

```powershell
# 1. Собрать фронтенд
cd ui
npm install
npm run build
cd ..

# 2. Запустить все модульные тесты
cargo test --workspace

# 3. Запустить CLI-бенчмарк, EICAR-тест и обновление баз
cargo run --release -p unfit-cli -- benchmark
cargo run --release -p unfit-cli -- eicar-test
cargo run --release -p unfit-cli -- update-db

# 4. Собрать настольное приложение Tauri v2 (с встроенным UI)
cargo build --release -p unfit-venuzdonoa
```

---

## 👤 Автор и ссылки

Разработано **[Mist-582](https://github.com/Mist-582)** под лицензией [MIT](LICENSE).

- **GitHub**: https://github.com/Mist-582
- **Telegram**: https://t.me/mist_582
- **Канал (@UnfitShop)**: https://t.me/UnfitShop
- **Discord**: https://discord.gg/8RwY28XkY3
- **Unfit-Zapret**: https://github.com/Mist-582/Unfit-Zapret
- **Unfit VPN Bot**: https://t.me/UnfitShopVPN_BOT
