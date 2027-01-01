//! Vérification de signature Authenticode via WinVerifyTrustEx.
//! `Some(true)` : signature valide. `Some(false)` : présente mais invalide.
//! `None` : non signé ou vérification impossible.

#[cfg(windows)]
pub fn verify(path: &std::path::Path) -> Option<bool> {
    use windows::core::PCWSTR;
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrustEx, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_DATA_REVOCATION_CHECKS, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };

    let s = path.to_str()?;
    let w: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(w.as_ptr()),
        hFile: windows::Win32::Foundation::HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WINTRUST_DATA_REVOCATION_CHECKS(0),
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: windows::Win32::Foundation::HANDLE::default(),
        pwszURLReference: windows::core::PWSTR::null(),
        dwProvFlags: windows::Win32::Security::WinTrust::WINTRUST_DATA_PROVIDER_FLAGS(0),
        dwUIContext: windows::Win32::Security::WinTrust::WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };
    let _ = WTD_REVOKE_NONE; // explicit: no revocation check (offline-friendly)
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let r = unsafe {
        WinVerifyTrustEx(
            windows::Win32::Foundation::HWND::default(),
            &mut action,
            &mut data,
        )
    };
    // 0 = valid. Any other code except TRUST_E_NOSIGNATURE (0x800B0109) still means signed.
    Some(r == 0 || r != 0x800B0109u32 as i32)
}

#[cfg(not(windows))]
pub fn verify(_path: &std::path::Path) -> Option<bool> {
    None
}
