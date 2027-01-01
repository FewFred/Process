//! Auto-mise à jour : dernière release GitHub, téléchargement de l'exe,
//! remplacement par un script externe puis redémarrage.

const REPO: &str = "FewFred/Process";
const ASSET: &str = "process-inspector.exe";

#[derive(Clone, Debug)]
pub struct Latest {
    pub tag: String,
    pub url: String,
}

#[derive(Debug)]
pub enum UpdateResult {
    UpToDate,
    Available(Latest),
    Failed(String),
}

/// Compare deux versions "vX.Y.Z" (ou "X.Y.Z"). True si `tag` est plus récent.
pub fn is_newer(current: &str, tag: &str) -> bool {
    let parse = |v: &str| -> Option<Vec<u32>> {
        v.trim_start_matches('v')
            .split('.')
            .map(|p| p.parse::<u32>().ok())
            .collect::<Option<Vec<_>>>()
    };
    let (Some(mut a), Some(mut b)) = (parse(current), parse(tag)) else {
        return false;
    };
    // Pad to equal length: [1, 0] must not compare older than [1, 0, 0].
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    b > a
}

fn json_string_field(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = body.find(&needle)? + needle.len();
    let rest = body[start..].trim_start_matches([':', ' ', '\t', '\n', '\r']);
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// Extrait le tag et l'URL de l'asset `process-inspector.exe` d'une réponse
/// de l'API `releases/latest` (parsing minimal, sans dépendance JSON).
/// Valeur string d'un champ JSON à partir d'une position, tolérant aux espaces.
fn json_value_after(body: &str, from: usize, key: &str) -> Option<usize> {
    let pos = body[from..].find(&format!("\"{key}\""))? + from;
    let rest = body[pos + key.len() + 2..].trim_start_matches([':', ' ', '\t', '\n', '\r']);
    let rest = rest.strip_prefix('"')?;
    Some(body.len() - rest.len())
}

/// URL de téléchargement de l'asset nommé `name`, en parcourant les
/// occurrences de `"name"` plutôt que la première mention de la chaîne.
fn asset_url(body: &str, name: &str) -> Option<String> {
    let mut search_from = 0;
    while let Some(pos) = body[search_from..].find("\"name\"") {
        let at = search_from + pos + "\"name\"".len();
        let value = body[at..].trim_start_matches([':', ' ', '\t', '\n', '\r']);
        let value = value.strip_prefix('"')?;
        let end = value.find('"')?;
        if &value[..end] == name {
            let url_pos = json_value_after(body, at, "browser_download_url")?;
            let end = body[url_pos..].find('"')? + url_pos;
            return Some(body[url_pos..end].to_owned());
        }
        search_from = at + end + 1;
    }
    None
}

pub fn parse_latest(body: &str) -> Option<Latest> {
    let tag = json_string_field(body, "tag_name")?;
    Some(Latest {
        tag,
        url: asset_url(body, ASSET)?,
    })
}

#[cfg(windows)]
fn http_get(host: &str, path: &str) -> Result<Vec<u8>, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
        WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_STATUS_CODE,
    };
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    unsafe {
        let agent = wide("ProcessInspector");
        let session = WinHttpOpen(
            PCWSTR(agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen a échoué".to_owned());
        }
        let _ = WinHttpSetTimeouts(session, 5000, 10000, 10000, 15000);
        let host_w = wide(host);
        let conn = WinHttpConnect(session, PCWSTR(host_w.as_ptr()), 443, 0);
        if conn.is_null() {
            let _ = WinHttpCloseHandle(session);
            return Err("WinHttpConnect a échoué".to_owned());
        }
        let verb = wide("GET");
        let path_w = wide(path);
        let req = WinHttpOpenRequest(
            conn,
            PCWSTR(verb.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if req.is_null() {
            let _ = WinHttpCloseHandle(conn);
            let _ = WinHttpCloseHandle(session);
            return Err("WinHttpOpenRequest a échoué".to_owned());
        }
        let send = WinHttpSendRequest(req, None, None, 0, 0, 0);
        if send.is_err() {
            let _ = WinHttpCloseHandle(req);
            let _ = WinHttpCloseHandle(conn);
            let _ = WinHttpCloseHandle(session);
            return Err("WinHttpSendRequest a échoué".to_owned());
        }
        let recv = WinHttpReceiveResponse(req, std::ptr::null_mut());
        if recv.is_err() {
            let _ = WinHttpCloseHandle(req);
            let _ = WinHttpCloseHandle(conn);
            let _ = WinHttpCloseHandle(session);
            return Err("WinHttpReceiveResponse a échoué".to_owned());
        }
        // Refuse error pages: require HTTP 200 before reading the body.
        let mut status = vec![0u16; 16];
        let mut len = status.len() as u32;
        let mut index = 0u32;
        let status_ok = WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE,
            windows::core::PCWSTR::null(),
            Some(status.as_mut_ptr() as *mut _),
            &mut len,
            &mut index,
        );
        let code: u32 = status
            .iter()
            .take_while(|&&c| (0x30..=0x39).contains(&c))
            .fold(0u32, |acc, &c| acc * 10 + (c as u32 - 0x30));
        if status_ok.is_err() || code != 200 {
            let _ = WinHttpCloseHandle(req);
            let _ = WinHttpCloseHandle(conn);
            let _ = WinHttpCloseHandle(session);
            return Err(format!("HTTP {code}"));
        }
        const MAX_BODY: usize = 100 * 1024 * 1024;
        let mut body = Vec::new();
        loop {
            let mut buf = [0u8; 8192];
            let mut read = 0u32;
            let r = WinHttpReadData(req, buf.as_mut_ptr() as *mut _, buf.len() as u32, &mut read);
            if r.is_err() {
                break;
            }
            if read == 0 {
                break;
            }
            if body.len() + read as usize > MAX_BODY {
                let _ = WinHttpCloseHandle(req);
                let _ = WinHttpCloseHandle(conn);
                let _ = WinHttpCloseHandle(session);
                return Err("réponse trop volumineuse".to_owned());
            }
            body.extend_from_slice(&buf[..read as usize]);
        }
        let _ = WinHttpCloseHandle(req);
        let _ = WinHttpCloseHandle(conn);
        let _ = WinHttpCloseHandle(session);
        Ok(body)
    }
}

#[cfg(not(windows))]
fn http_get(_host: &str, _path: &str) -> Result<Vec<u8>, String> {
    Err("non-Windows".to_owned())
}

fn split_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = rest.split_once('/')?;
    Some((host.to_owned(), format!("/{path}")))
}

/// Récupère la dernière release du dépôt.
pub fn check_latest() -> UpdateResult {
    let path = format!("/repos/{REPO}/releases/latest");
    let Ok(body) = http_get("api.github.com", &path) else {
        return UpdateResult::Failed("serveur GitHub injoignable".to_owned());
    };
    let Ok(text) = String::from_utf8(body) else {
        return UpdateResult::Failed("réponse GitHub illisible".to_owned());
    };
    match parse_latest(&text) {
        Some(l) if is_newer(env!("CARGO_PKG_VERSION"), &l.tag) => UpdateResult::Available(l),
        Some(_) => UpdateResult::UpToDate,
        None => UpdateResult::Failed("release introuvable".to_owned()),
    }
}

/// Télécharge l'asset d'une release et vérifie son SHA-256 contre le
/// fichier `.sha256` publié à côté de l'asset.
pub fn download(url: &str) -> Result<Vec<u8>, String> {
    let (host, path) = split_url(url).ok_or("URL invalide")?;
    let data = http_get(&host, &path)?;
    let expected = http_get(&host, &format!("{path}.sha256"))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|t| t.split_whitespace().next().map(str::to_owned));
    let Some(expected) = expected else {
        return Err("fichier .sha256 introuvable, installation annulée".to_owned());
    };
    let actual = crate::sha256::hex(&data);
    if !actual.eq_ignore_ascii_case(&expected) {
        return Err("SHA-256 de l'asset ne correspond pas, installation annulée".to_owned());
    }
    Ok(data)
}

/// Écrit le nouvel exe + un script qui attend la sortie du processus,
/// remplace l'exe, puis relance. Le processus courant s'arrête ensuite.
pub fn install(data: Vec<u8>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let tmp = std::env::temp_dir().join("process-inspector-new.exe");
    std::fs::write(&tmp, data).map_err(|e| e.to_string())?;
    let script = std::env::temp_dir().join("process-inspector-update.ps1");
    // Single-quoted PowerShell literals: escape apostrophes by doubling them.
    let ps = |p: &std::path::Path| p.display().to_string().replace('\'', "''");
    let content = format!(
        "$exe = '{}'\n$new = '{}'\nwhile (Get-Process -Name 'process-inspector' -ErrorAction SilentlyContinue) {{ Start-Sleep -Milliseconds 200 }}\nCopy-Item -Force $new $exe\nRemove-Item $new -ErrorAction SilentlyContinue\nRemove-Item $PSCommandPath -ErrorAction SilentlyContinue\nStart-Process $exe\n",
        ps(&exe),
        ps(&tmp)
    );
    std::fs::write(&script, content).map_err(|e| e.to_string())?;
    std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-WindowStyle",
            "Hidden",
            "-File",
            &script.to_string_lossy(),
        ])
        .spawn()
        .map_err(|e| e.to_string())?;
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_compare() {
        assert!(is_newer("0.5.1", "v0.6.0"));
        assert!(is_newer("0.5.1", "0.5.2"));
        assert!(!is_newer("0.6.0", "v0.5.1"));
        assert!(!is_newer("0.5.1", "v0.5.1"));
        assert!(!is_newer("0.5.1", "nonsense"));
        // Une longueur inégale ne doit pas fausser la comparaison.
        assert!(!is_newer("1.0", "v1.0.0"));
        assert!(is_newer("1.0", "v1.0.1"));
        assert!(!is_newer("1.0.1", "v1.0"));
    }

    #[test]
    fn parses_pretty_printed_release_json() {
        let body = r#"{
  "tag_name": "v0.7.0",
  "assets": [
    {
      "name": "other",
      "browser_download_url": "https://x/y"
    },
    {
      "name": "process-inspector.exe",
      "browser_download_url": "https://github.com/FewFred/Process/releases/download/v0.7.0/process-inspector.exe"
    }
  ]
}"#;
        let l = parse_latest(body).unwrap();
        assert_eq!(l.tag, "v0.7.0");
        assert!(l.url.ends_with("process-inspector.exe"));
    }

    #[test]
    fn parses_latest_release_json() {
        let body = r#"{"tag_name": "v0.6.0", "assets": [
            {"name": "process-inspector.exe", "browser_download_url": "https://github.com/FewFred/Process/releases/download/v0.6.0/process-inspector.exe"},
            {"name": "other", "browser_download_url": "https://x/y"}]}"#;
        let l = parse_latest(body).unwrap();
        assert_eq!(l.tag, "v0.6.0");
        assert!(l.url.ends_with("process-inspector.exe"));
    }

    #[test]
    #[ignore]
    fn probe_download_asset() {
        let url =
            "https://github.com/FewFred/Process/releases/download/v0.6.2/process-inspector.exe";
        let data = download(url).expect("téléchargement");
        assert!(data.len() > 1_000_000, "asset trop petit: {}", data.len());
        println!("téléchargé {} octets depuis {}", data.len(), url);
    }

    #[test]
    #[ignore]
    fn probe_check_latest() {
        match check_latest() {
            UpdateResult::UpToDate => println!("à jour"),
            UpdateResult::Available(l) => println!("{} -> {}", l.tag, l.url),
            UpdateResult::Failed(e) => panic!("échec : {e}"),
        }
    }

    #[test]
    fn split_url_keeps_host_and_path() {
        assert_eq!(
            split_url("https://github.com/a/b"),
            Some(("github.com".to_owned(), "/a/b".to_owned()))
        );
        assert_eq!(split_url("http://x/y"), None);
    }
}
