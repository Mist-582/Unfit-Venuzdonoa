import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import type {
  AppOverview,
  AutoRepairConfig,
  AutoUpdateConfig,
  AutorunEntry,
  CloudLookupResult,
  EcoConfig,
  ExclusionItem,
  FeedDescriptor,
  FeedUpdateReport,
  LogicalDriveInfo,
  NetworkConnectionEntry,
  ProcessEntry,
  QuarantineEntry,
  RansomwareAlert,
  RansomwareStatus,
  RealtimeEvent,
  ScanProgress,
  ScanSummary,
  SelfDefenseStatus,
  ThreatFinding,
  UpdateCheckResult,
  UsbDriveInfo,
  UsbGuardConfig,
  UsbGuardStatus,
  UsbScanProgress,
  UsbScanRecord,
  WebShieldStatus,
  WindowsHealthReport,
  WindowsRepairStatus,
  WindowsSecurityStatus,
} from "./types";

export const api = {
  getOverview: () => invoke<AppOverview>("get_overview"),
  startScan: (
    mode: "quick" | "full" | "custom" | "single_file",
    paths: string[],
    autoQuarantine: boolean
  ) =>
    invoke<ScanSummary>("start_scan", {
      mode,
      paths,
      autoQuarantine,
    }),
  cancelScan: () => invoke<void>("cancel_scan"),
  runEicarTest: () => invoke<ScanSummary>("run_eicar_self_test"),

  setRealtimeShield: (enabled: boolean, autoQuarantine: boolean) =>
    invoke<boolean>("set_realtime_shield", { enabled, autoQuarantine }),
  getRealtimeEvents: () =>
    invoke<[string[], RealtimeEvent[]]>("get_realtime_events"),

  setRansomwareShield: (enabled: boolean) =>
    invoke<RansomwareStatus>("set_ransomware_shield", { enabled }),
  getRansomwareStatus: () =>
    invoke<RansomwareStatus>("get_ransomware_status"),

  listProcesses: () => invoke<ProcessEntry[]>("list_processes"),
  terminateProcess: (pid: number) => invoke<void>("terminate_process", { pid }),

  listConnections: () =>
    invoke<NetworkConnectionEntry[]>("list_connections"),
  blockIp: (ip: string) => invoke<string>("block_ip", { ip }),
  toggleWebShield: (enabled: boolean) =>
    invoke<WebShieldStatus>("toggle_web_shield", { enabled }),
  checkUrlReputation: (url: string) =>
    invoke<{
      input: string;
      host: string;
      is_malicious: boolean;
      reason: string;
    }>("check_url_reputation", { url }),

  listQuarantine: () => invoke<QuarantineEntry[]>("list_quarantine_items"),
  quarantineTarget: (path: string, threatName: string, aiScore: number) =>
    invoke<QuarantineEntry>("quarantine_target", {
      path,
      threatName,
      aiScore,
    }),
  restoreQuarantine: (id: string) =>
    invoke<string>("restore_quarantine_item", { id }),
  deleteQuarantine: (id: string) =>
    invoke<void>("delete_quarantine_item", { id }),
  purgeQuarantine: () => invoke<number>("purge_quarantine"),

  getAutoruns: () => invoke<AutorunEntry[]>("get_autoruns"),
  disableAutorun: (name: string) => invoke<void>("disable_autorun", { name }),
  getUsbDrives: () => invoke<UsbDriveInfo[]>("get_usb_drives"),
  shredFile: (path: string, passes: number) =>
    invoke<{ path: string; bytes_shredded: number; passes: number }>(
      "shred_target_file",
      { path, passes }
    ),
  runPrivacyCleaner: (dryRun: boolean) =>
    invoke<{
      scanned_files: number;
      deleted_files: number;
      reclaimed_mb: number;
    }>("run_privacy_cleaner", { dryRun }),

  setEcoConfig: (config: EcoConfig) =>
    invoke<EcoConfig>("set_eco_config", { config }),
  getFeedsCatalog: () => invoke<FeedDescriptor[]>("get_feeds_catalog"),
  updateThreatDb: () => invoke<FeedUpdateReport>("update_threat_db"),

  setCloudKeys: (keys: {
    kaspersky_opentip?: string;
    virustotal?: string;
    malwarebazaar?: string;
  }) => invoke<void>("set_cloud_keys", { keys }),
  getCloudKeysStatus: () =>
    invoke<{
      kaspersky_opentip?: string;
      virustotal?: string;
      malwarebazaar?: string;
    }>("get_cloud_keys_status"),
  cloudHashLookup: (
    provider: "kaspersky" | "virustotal" | "malwarebazaar",
    sha256: string
  ) => invoke<CloudLookupResult>("cloud_hash_lookup", { provider, sha256 }),

  checkUpdates: (customServerUrl?: string) =>
    invoke<UpdateCheckResult>("check_updates", {
      customServerUrl: customServerUrl || null,
    }),

  dismissRecentThreat: (filePath: string) =>
    invoke<void>("dismiss_recent_threat", { filePath }),
  getWindowsSecurity: () =>
    invoke<WindowsSecurityStatus>("get_windows_security"),
  configureDefenderExclusions: () =>
    invoke<string>("configure_defender_exclusions"),
  toggleElevatedAutostart: (enabled: boolean) =>
    invoke<boolean>("toggle_elevated_autostart", { enabled }),
  createDesktopShortcut: () => invoke<string>("create_desktop_shortcut"),
  openWindowsSecurity: () => invoke<void>("open_windows_security"),
  openExternalUrl: (url: string) =>
    invoke<void>("open_external_url", { url }),
  getAutoUpdateConfig: () =>
    invoke<AutoUpdateConfig>("get_auto_update_config"),
  setAutoUpdateConfig: (config: AutoUpdateConfig) =>
    invoke<AutoUpdateConfig>("set_auto_update_config", { config }),
  downloadAndInstallUpdate: (downloadUrl: string, expectedSha256?: string | null) =>
    invoke<string>("download_and_install_update", {
      downloadUrl,
      expectedSha256: expectedSha256 || null,
    }),

  listExclusions: () => invoke<ExclusionItem[]>("list_exclusions"),
  addExclusion: (value: string) =>
    invoke<ExclusionItem[]>("add_exclusion", { value }),
  removeExclusion: (value: string) =>
    invoke<ExclusionItem[]>("remove_exclusion", { value }),

  getUsbGuardStatus: () => invoke<UsbGuardStatus>("get_usb_guard_status"),
  setUsbGuardConfig: (config: UsbGuardConfig) =>
    invoke<UsbGuardConfig>("set_usb_guard_config", { config }),
  cancelUsbScan: () => invoke<void>("cancel_usb_scan"),
  unhideUsbDriveFiles: (root: string) =>
    invoke<number>("unhide_usb_drive_files", { root }),

  getWindowsRepairStatus: () =>
    invoke<WindowsRepairStatus>("get_windows_repair_status"),
  setAutoRepairConfig: (config: AutoRepairConfig) =>
    invoke<AutoRepairConfig>("set_auto_repair_config", { config }),
  runWindowsHealthCheck: () =>
    invoke<WindowsHealthReport>("run_windows_health_check"),
  runWindowsAutoRepair: (deepOsRepair: boolean) =>
    invoke<WindowsHealthReport>("run_windows_auto_repair", { deepOsRepair }),

  getLogicalDrives: () => invoke<LogicalDriveInfo[]>("get_logical_drives"),
  pickFolder: (initialDir?: string) =>
    invoke<string | null>("pick_folder", { initialDir: initialDir || null }),
  pickFile: (initialDir?: string) =>
    invoke<string | null>("pick_file", { initialDir: initialDir || null }),
  getSelfDefenseStatus: () =>
    invoke<SelfDefenseStatus>("get_self_defense_status"),

  runAsmBenchmark: () =>
    invoke<{
      cpu_brand: string;
      avx2: boolean;
      sse42: boolean;
      asm_active: boolean;
      entropy_sample: number;
      entropy_mb_s: number;
      xor_simd_mb_s: number;
    }>("run_asm_benchmark"),

  onScanProgress: (cb: (p: ScanProgress) => void): Promise<UnlistenFn> =>
    listen<ScanProgress>("scan-progress", (e) => cb(e.payload)),
  onThreatDetected: (cb: (t: ThreatFinding) => void): Promise<UnlistenFn> =>
    listen<ThreatFinding>("threat-detected", (e) => cb(e.payload)),
  onRansomwareAlert: (cb: (a: RansomwareAlert) => void): Promise<UnlistenFn> =>
    listen<RansomwareAlert>("ransomware-alert", (e) => cb(e.payload)),
  onDbAutoUpdated: (cb: (r: FeedUpdateReport) => void): Promise<UnlistenFn> =>
    listen<FeedUpdateReport>("db-auto-updated", (e) => cb(e.payload)),
  onAppUpdateAvailable: (cb: (u: UpdateCheckResult) => void): Promise<UnlistenFn> =>
    listen<UpdateCheckResult>("app-update-available", (e) => cb(e.payload)),
  onUsbScanStarted: (
    cb: (p: { root: string; label: string }) => void
  ): Promise<UnlistenFn> =>
    listen<{ root: string; label: string }>("usb-scan-started", (e) => cb(e.payload)),
  onUsbScanProgress: (cb: (p: UsbScanProgress) => void): Promise<UnlistenFn> =>
    listen<UsbScanProgress>("usb-scan-progress", (e) => cb(e.payload)),
  onUsbScanCompleted: (cb: (r: UsbScanRecord) => void): Promise<UnlistenFn> =>
    listen<UsbScanRecord>("usb-scan-completed", (e) => cb(e.payload)),
  onWindowsRepaired: (cb: (r: WindowsHealthReport) => void): Promise<UnlistenFn> =>
    listen<WindowsHealthReport>("windows-repaired", (e) => cb(e.payload)),
  onTamperAlert: (cb: (s: SelfDefenseStatus) => void): Promise<UnlistenFn> =>
    listen<SelfDefenseStatus>("tamper-alert", (e) => cb(e.payload)),
};
