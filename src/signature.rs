//! Vérification de signature Authenticode via WinVerifyTrustEx.
//! `None` : non signé ou vérification impossible.
//! Choix FILE d'abord, puis fallback catalogue (binaires System32 signés par .cat).

#[derive(Clone, Debug)]
pub struct SigInfo {
    pub valid: bool,
    pub signer: Option<String>,
}

#[cfg(windows)]
pub fn verify(path: &std::path::Path) -> Option<SigInfo> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::TRUST_E_NOSIGNATURE;

    let w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let (r, signer) = verify_file(&w);
    if r != TRUST_E_NOSIGNATURE.0 {
        return Some(SigInfo {
            valid: r == 0,
            signer,
        });
    }
    // Fallback catalogue : System32 et binaires natifs signés par .cat.
    let (r, signer) = verify_catalog(&w)?;
    if r == TRUST_E_NOSIGNATURE.0 {
        return None;
    }
    Some(SigInfo {
        valid: r == 0,
        signer,
    })
}

#[cfg(windows)]
fn base_data(
    choice: windows::Win32::Security::WinTrust::WINTRUST_DATA_UNION_CHOICE,
) -> windows::Win32::Security::WinTrust::WINTRUST_DATA {
    use windows::Win32::Security::WinTrust::{
        WINTRUST_DATA, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_REVOKE_NONE, WTD_STATEACTION_VERIFY,
        WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
    };
    WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: unsafe { std::mem::zeroed() },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: windows::Win32::Foundation::HANDLE::default(),
        pwszURLReference: windows::core::PWSTR::null(),
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        pSignatureSettings: std::ptr::null_mut(),
    }
}

/// Exécute VERIFY puis CLOSE systématiquement : l'état WinTrust est toujours libéré.
#[cfg(windows)]
fn run_verify(
    data: &mut windows::Win32::Security::WinTrust::WINTRUST_DATA,
) -> (i32, Option<String>) {
    use windows::Win32::Foundation::{HWND, INVALID_HANDLE_VALUE};
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrustEx, WINTRUST_ACTION_GENERIC_VERIFY_V2, WTD_STATEACTION_CLOSE,
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let hwnd = HWND(INVALID_HANDLE_VALUE.0);
    let r = unsafe { WinVerifyTrustEx(hwnd, &mut action, data) };
    let signer = if r == 0 && !data.hWVTStateData.is_invalid() {
        signer_name(data.hWVTStateData)
    } else {
        None
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = unsafe { WinVerifyTrustEx(hwnd, &mut action, data) };
    (r, signer)
}

#[cfg(windows)]
fn verify_file(w: &[u16]) -> (i32, Option<String>) {
    use windows::core::PCWSTR;
    use windows::Win32::Security::WinTrust::{
        WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    };
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(w.as_ptr()),
        hFile: windows::Win32::Foundation::HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = base_data(WTD_CHOICE_FILE);
    data.Anonymous = WINTRUST_DATA_0 {
        pFile: &mut file_info,
    };
    run_verify(&mut data)
}

#[cfg(windows)]
fn verify_catalog(w: &[u16]) -> Option<(i32, Option<String>)> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::GENERIC_READ;
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminReleaseContext,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, OPEN_EXISTING,
    };

    unsafe {
        let mut hcatadmin: isize = 0;
        CryptCATAdminAcquireContext2(
            &mut hcatadmin,
            None,
            windows::core::w!("SHA256"),
            None,
            None,
        )
        .ok()?;
        let hfile = match CreateFileW(
            PCWSTR(w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        ) {
            Ok(h) => h,
            Err(_) => {
                let _ = CryptCATAdminReleaseContext(hcatadmin, 0);
                return None;
            }
        };
        let result = catalog_verify(hcatadmin, hfile, w);
        let _ = windows::Win32::Foundation::CloseHandle(hfile);
        let _ = CryptCATAdminReleaseContext(hcatadmin, 0);
        result
    }
}

#[cfg(windows)]
fn catalog_verify(
    hcatadmin: isize,
    hfile: windows::Win32::Foundation::HANDLE,
    w: &[u16],
) -> Option<(i32, Option<String>)> {
    use windows::core::PCWSTR;
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
        CryptCATAdminReleaseCatalogContext,
    };
    use windows::Win32::Security::WinTrust::{
        WINTRUST_CATALOG_INFO, WINTRUST_DATA_0, WTD_CHOICE_CATALOG,
    };

    unsafe {
        // Hash du fichier (deux passes : taille puis buffer).
        let mut cb: u32 = 0;
        CryptCATAdminCalcHashFromFileHandle2(hcatadmin, hfile, &mut cb, None, None).ok()?;
        if cb == 0 {
            return None;
        }
        let mut hash = vec![0u8; cb as usize];
        CryptCATAdminCalcHashFromFileHandle2(
            hcatadmin,
            hfile,
            &mut cb,
            Some(hash.as_mut_ptr()),
            None,
        )
        .ok()?;
        let hcatinfo = CryptCATAdminEnumCatalogFromHash(hcatadmin, &hash, None, None);
        if hcatinfo == 0 {
            return None;
        }
        let mut catalog = WINTRUST_CATALOG_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: PCWSTR::null(),
            pcwszMemberTag: PCWSTR::null(),
            pcwszMemberFilePath: PCWSTR(w.as_ptr()),
            hMemberFile: hfile,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash.len() as u32,
            pcCatalogContext: std::ptr::null_mut(),
            hCatAdmin: hcatadmin,
        };
        let mut data = base_data(WTD_CHOICE_CATALOG);
        data.Anonymous = WINTRUST_DATA_0 {
            pCatalog: &mut catalog,
        };
        let result = run_verify(&mut data);
        let _ = CryptCATAdminReleaseCatalogContext(hcatadmin, hcatinfo, 0);
        Some(result)
    }
}

#[cfg(windows)]
fn signer_name(state: windows::Win32::Foundation::HANDLE) -> Option<String> {
    use windows::Win32::Security::Cryptography::{
        CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    };
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if sgnr.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(sgnr, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 256];
        let len = CertGetNameStringW(
            (*cert).pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut buf),
        );
        if len <= 1 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..(len - 1) as usize])
            .trim()
            .to_owned();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

#[cfg(not(windows))]
pub fn verify(_path: &std::path::Path) -> Option<SigInfo> {
    None
}

#[cfg(windows)]
#[test]
#[ignore]
fn probe_catalog() {
    let k = verify(std::path::Path::new(r"C:\Windows\System32\kernel32.dll"));
    eprintln!("kernel32: {:?}", k);
    let u = verify(std::path::Path::new("target/debug/process-inspector.exe"));
    eprintln!("debug exe: {:?}", u);
}
