//! Windows Authenticode + Catalog Digital Signature Verification & Token Elevation.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;

const MAX_TRUST_CACHE: usize = 8_192;

static TRUST_CACHE: OnceLock<Mutex<HashMap<String, (u64, u64, bool)>>> = OnceLock::new();

fn trust_cache() -> &'static Mutex<HashMap<String, (u64, u64, bool)>> {
    TRUST_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(windows)]
fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Native Win32 elevation check (`TokenElevation`) — no subprocess (`net session`) spawned.
pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elev as *mut TOKEN_ELEVATION as *mut c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elev.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Verifies either embedded Authenticode signature (`WTD_CHOICE_FILE`)
/// or Windows Catalog signature (`WTD_CHOICE_CATALOG`, used by inbox Windows files like cmd.exe).
pub fn verify_windows_signature(path: &Path) -> bool {
    #[cfg(windows)]
    {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return false,
        };
        let size = meta.len();
        let mtime = crate::scan_cache::file_mtime_secs(&meta);
        let key = path.to_string_lossy().to_ascii_lowercase();

        if let Ok(guard) = trust_cache().lock() {
            if let Some(&(cs, cm, verified)) = guard.get(&key) {
                if cs == size && cm == mtime {
                    return verified;
                }
            }
        }

        let verified = verify_embedded_authenticode(path) || verify_catalog_signature(path);

        if let Ok(mut guard) = trust_cache().lock() {
            if guard.len() >= MAX_TRUST_CACHE {
                guard.clear();
            }
            guard.insert(key, (size, mtime, verified));
        }

        verified
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

#[cfg(windows)]
fn verify_embedded_authenticode(path: &Path) -> bool {
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let wide = to_wide_null(path.as_os_str());
    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = wide.as_ptr();

        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let mut wtd: WINTRUST_DATA = std::mem::zeroed();
        wtd.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        wtd.dwUIChoice = WTD_UI_NONE;
        wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wtd.dwUnionChoice = WTD_CHOICE_FILE;
        wtd.Anonymous = WINTRUST_DATA_0 {
            pFile: &mut file_info,
        };
        wtd.dwStateAction = WTD_STATEACTION_VERIFY;
        wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        let res = WinVerifyTrust(
            core::ptr::null_mut(),
            &mut action,
            &mut wtd as *mut _ as *mut _,
        );
        wtd.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            core::ptr::null_mut(),
            &mut action,
            &mut wtd as *mut _ as *mut _,
        );
        res == 0
    }
}

#[cfg(windows)]
fn verify_catalog_signature(path: &Path) -> bool {
    use std::fmt::Write as _;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
        WINTRUST_DATA_0, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let path_wide = to_wide_null(path.as_os_str());
    unsafe {
        let mut h_cat_admin: isize = 0;
        if CryptCATAdminAcquireContext2(
            &mut h_cat_admin,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
        ) == 0
        {
            return false;
        }

        let h_file = CreateFileW(
            path_wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        if h_file == INVALID_HANDLE_VALUE {
            CryptCATAdminReleaseContext(h_cat_admin, 0);
            return false;
        }

        let mut hash_len: u32 = 64;
        let mut hash = vec![0u8; hash_len as usize];
        if CryptCATAdminCalcHashFromFileHandle2(
            h_cat_admin,
            h_file,
            &mut hash_len,
            hash.as_mut_ptr(),
            0,
        ) == 0
        {
            if hash_len > 64 && hash_len <= 1024 {
                hash.resize(hash_len as usize, 0);
                if CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin,
                    h_file,
                    &mut hash_len,
                    hash.as_mut_ptr(),
                    0,
                ) == 0
                {
                    CloseHandle(h_file);
                    CryptCATAdminReleaseContext(h_cat_admin, 0);
                    return false;
                }
            } else {
                CloseHandle(h_file);
                CryptCATAdminReleaseContext(h_cat_admin, 0);
                return false;
            }
        }
        hash.truncate(hash_len as usize);

        let mut tag_hex = String::with_capacity(hash.len() * 2);
        for b in &hash {
            let _ = write!(&mut tag_hex, "{:02X}", b);
        }
        let tag_wide: Vec<u16> = tag_hex.encode_utf16().chain(std::iter::once(0)).collect();

        let mut verified = false;
        let mut h_cat_info = CryptCATAdminEnumCatalogFromHash(
            h_cat_admin,
            hash.as_ptr(),
            hash.len() as u32,
            0,
            std::ptr::null_mut(),
        );

        while h_cat_info != 0 {
            let mut cat_info: CATALOG_INFO = std::mem::zeroed();
            cat_info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
            if CryptCATCatalogInfoFromContext(h_cat_info, &mut cat_info, 0) != 0 {
                let mut wci: WINTRUST_CATALOG_INFO = std::mem::zeroed();
                wci.cbStruct = std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32;
                wci.pcwszCatalogFilePath = cat_info.wszCatalogFile.as_ptr();
                wci.pcwszMemberTag = tag_wide.as_ptr();
                wci.pcwszMemberFilePath = path_wide.as_ptr();
                wci.hMemberFile = h_file;
                wci.pbCalculatedFileHash = hash.as_mut_ptr();
                wci.cbCalculatedFileHash = hash.len() as u32;
                wci.hCatAdmin = h_cat_admin;

                let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                let mut wtd: WINTRUST_DATA = std::mem::zeroed();
                wtd.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
                wtd.dwUIChoice = WTD_UI_NONE;
                wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
                wtd.Anonymous = WINTRUST_DATA_0 { pCatalog: &mut wci };
                wtd.dwStateAction = WTD_STATEACTION_VERIFY;
                wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

                let res = WinVerifyTrust(
                    core::ptr::null_mut(),
                    &mut action,
                    &mut wtd as *mut _ as *mut _,
                );
                wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                let _ = WinVerifyTrust(
                    core::ptr::null_mut(),
                    &mut action,
                    &mut wtd as *mut _ as *mut _,
                );
                if res == 0 {
                    CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0);
                    verified = true;
                    break;
                }
            }
            h_cat_info = CryptCATAdminEnumCatalogFromHash(
                h_cat_admin,
                hash.as_ptr(),
                hash.len() as u32,
                0,
                &mut h_cat_info,
            );
        }

        CloseHandle(h_file);
        CryptCATAdminReleaseContext(h_cat_admin, 0);
        verified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn test_windows_catalog_verified_binaries() {
        let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        if cmd.exists() {
            assert!(
                verify_windows_signature(cmd),
                "cmd.exe should verify via Windows catalog"
            );
        }
        let explorer = Path::new(r"C:\Windows\explorer.exe");
        if explorer.exists() {
            assert!(
                verify_windows_signature(explorer),
                "explorer.exe should verify via Windows catalog or Authenticode"
            );
        }
    }
}
