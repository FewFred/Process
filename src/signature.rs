//! Vérification de signature Authenticode via WinVerifyTrustEx.
//! `None` : non signé ou vérification impossible.

#[derive(Clone, Debug)]
pub struct SigInfo {
    pub valid: bool,
    pub signer: Option<String>,
}

#[cfg(windows)]
pub fn verify(path: &std::path::Path) -> Option<SigInfo> {
    use windows::core::PCWSTR;
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrustEx, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_DATA_REVOCATION_CHECKS, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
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
    if r == 0x800B0109u32 as i32 {
        return None; // TRUST_E_NOSIGNATURE
    }
    let signer = if r == 0 && !data.hWVTStateData.is_invalid() {
        signer_name(data.hWVTStateData)
    } else {
        None
    };
    // Free the state data.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let _ = unsafe {
        WinVerifyTrustEx(
            windows::Win32::Foundation::HWND::default(),
            &mut action,
            &mut data,
        )
    };
    Some(SigInfo {
        valid: r == 0,
        signer,
    })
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
