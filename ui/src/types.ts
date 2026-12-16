export type ThemeId =
  | "venuzdonoa"
  | "delzogade"
  | "cyber-sentinel"
  | "arctic-minimal";

export type NavTab =
  | "dashboard"
  | "scanner"
  | "realtime"
  | "guard"
  | "quarantine"
  | "toolkit"
  | "settings"
  | "about";

export interface CpuCapabilities {
  arch: string;
  cpu_brand: string;
  logical_cores: number;
  sse42: boolean;
  avx2: boolean;
  aes_ni: boolean;
  sha_ni: boolean;
  popcnt: boolean;
  asm_kernels_active: boolean;
}

export interface SystemHealth {
  cpu_caps: CpuCapabilities;
  total_ram_mb: number;
  used_ram_mb: number;
  app_ram_mb: number;
  process_count: number;
  is_admin: boolean;
}

export interface WindowsSecurityStatus {
  is_admin: boolean;
  registered_antiviruses: string[];
  defender_realtime_enabled?: boolean | null;
  elevated_autostart_enabled: boolean;
  defender_exclusions_configured: boolean;
  desktop_shortcut_exists?: boolean;
  note: string;
}

export interface DbStats {
  sha256_count: number;
  md5_count: number;
  domain_count: number;
  ip_count: number;
  last_updated?: string | null;
  yara_rules_dir: string;
}

export interface EcoConfig {
  eco_mode: boolean;
  game_mode: boolean;
  max_threads: number;
  skip_files_over_mb: number;
}

export interface ThreatFinding {
  file_path: string;
  file_name: string;
  sha256: string;
  size_bytes: number;
  verdict: "clean" | "suspicious" | "malicious";
  detection_engine: string;
  threat_name: string;
  ai_score: number;
  entropy: number;
  yara_matches: string[];
  reasons: string[];
  auto_quarantined: boolean;
  detected_at: string;
}

export interface WebShieldStatus {
  enabled: boolean;
  blocked_domains_count: number;
  hosts_path: string;
}

export interface AppOverview {
  version: string;
  author_name: string;
  author_github: string;
  repo_url: string;
  health: SystemHealth;
  db_stats: DbStats;
  yara_rule_files: number;
  realtime_active: boolean;
  auto_quarantine: boolean;
  ransomware_active: boolean;
  usb_auto_scan: boolean;
  windows_auto_repair: boolean;
  web_shield: WebShieldStatus;
  eco: EcoConfig;
  quarantine_count: number;
  recent_threats: ThreatFinding[];
}

export interface ScanProgress {
  scanned_files: number;
  total_files: number;
  bytes_scanned: number;
  threats_found: number;
  current_file: string;
  speed_mb_s: number;
  percent: number;
  phase: string;
  finished: boolean;
  cancelled: boolean;
}

export interface ScanSummary {
  mode: string;
  scanned_files: number;
  bytes_scanned: number;
  duration_ms: number;
  throughput_mb_s: number;
  threats: ThreatFinding[];
  cancelled: boolean;
}

export interface RealtimeEvent {
  timestamp: string;
  path: string;
  action: string;
  finding?: ThreatFinding | null;
}

export interface RansomwareAlert {
  timestamp: string;
  canary_path: string;
  event_kind: string;
  severity: string;
  message: string;
}

export interface RansomwareStatus {
  enabled: boolean;
  canary_paths: string[];
  alerts: RansomwareAlert[];
}

export interface ProcessEntry {
  pid: number;
  name: string;
  exe_path: string;
  cmdline: string;
  cpu_percent: number;
  memory_mb: number;
  risk_score: number;
  risk_reasons: string[];
}

export interface NetworkConnectionEntry {
  protocol: string;
  local_addr: string;
  remote_addr: string;
  remote_ip: string;
  state: string;
  pid: number;
  process_name: string;
  is_malicious: boolean;
  threat_note?: string | null;
}

export interface QuarantineEntry {
  id: string;
  original_path: string;
  file_name: string;
  sha256: string;
  threat_name: string;
  ai_score: number;
  size_bytes: number;
  quarantined_at: string;
  vault_file: string;
}

export interface AutorunEntry {
  id: string;
  hive: string;
  name: string;
  command: string;
  suspicious: boolean;
  reason?: string | null;
}

export interface UsbDriveInfo {
  root: string;
  label: string;
  has_autorun_inf: boolean;
  suspicious_files: string[];
}

export interface FeedDescriptor {
  id: string;
  name: string;
  kind: string;
  url: string;
  source_org: string;
}

export interface FeedUpdateReport {
  updated_at: string;
  total_hashes: number;
  total_domains: number;
  total_ips: number;
  yara_files_saved: number;
  feed_results: {
    id: string;
    name: string;
    ok: boolean;
    entries_added: number;
    error?: string | null;
  }[];
}

export interface CloudLookupResult {
  provider: string;
  sha256: string;
  verdict: string;
  detection_name?: string | null;
  raw_summary: string;
}

export interface ExclusionItem {
  value: string;
  kind: string;
  builtin: boolean;
  note: string;
}

export interface AutoUpdateConfig {
  auto_db_update: boolean;
  db_interval_hours: number;
  auto_app_check: boolean;
  custom_server_url?: string | null;
}

export interface UpdateCheckResult {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_notes: string;
  download_url: string;
  expected_sha256?: string | null;
  is_direct_exe: boolean;
  source: string;
}

export interface UsbGuardConfig {
  enabled: boolean;
  auto_quarantine: boolean;
  auto_unhide_on_worm: boolean;
}

export interface UsbScanRecord {
  timestamp: string;
  root: string;
  label: string;
  scanned_files: number;
  threats_found: number;
  auto_quarantined: number;
  unhidden_files: number;
  duration_ms: number;
  status: string;
}

export interface UsbScanProgress {
  root: string;
  label: string;
  scanned_files: number;
  total_files: number;
  percent: number;
  threats_found: number;
  speed_mb_s: number;
  current_file: string;
  phase: string;
}

export interface UsbGuardStatus {
  enabled: boolean;
  auto_quarantine: boolean;
  auto_unhide_on_worm: boolean;
  scanning_drive?: string | null;
  active_progress?: UsbScanProgress | null;
  history: UsbScanRecord[];
}

export interface LogicalDriveInfo {
  root: string;
  label: string;
  drive_type: string;
  total_gb: number;
  free_gb: number;
  is_removable: boolean;
}

export interface SelfDefenseStatus {
  exe_locked: boolean;
  exe_sha256: string;
  acl_hardened: boolean;
  exclusions_signed: boolean;
  tamper_detected: boolean;
  tamper_alerts: string[];
}

export interface AutoRepairConfig {
  enabled: boolean;
  auto_fix_registry_and_shell: boolean;
  auto_fix_system_files: boolean;
  auto_restart_explorer: boolean;
}

export interface RepairIssue {
  id: string;
  category: string;
  severity: string;
  title: string;
  details: string;
  fixed: boolean;
  fix_action: string;
}

export interface WindowsHealthReport {
  checked_at: string;
  healthy: boolean;
  issues_found: number;
  issues_repaired: number;
  user_files_preserved: boolean;
  deep_integrity_checked: boolean;
  dism_status?: string | null;
  sfc_status?: string | null;
  items: RepairIssue[];
}

export interface WindowsRepairStatus {
  config: AutoRepairConfig;
  repair_in_progress: boolean;
  last_report?: WindowsHealthReport | null;
  total_repairs_performed: number;
}
