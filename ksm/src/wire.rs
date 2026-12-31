//! The SDK's requests go through here instead of through its own client. That one has no limit for an answer, follows other addresses, waits for
//! minutes when it is told to, and gives answers to code that ends with a panic when something in them is missing. Here every answer is looked at,
//! and only what the SDK needs goes on to it.

use crate::config::{Test, bytes_of, is_keepers, is_point, is_uid};
use keeper_secrets_manager_core::constants::get_keeper_public_keys;
use keeper_secrets_manager_core::crypto::CryptoUtils;
use keeper_secrets_manager_core::custom_error::KSMRError;
use keeper_secrets_manager_core::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value, json};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MOST_BYTES: u64 = 16 * 1024 * 1024;
const MOST_CALLS: u32 = 8;
const MOST_THINGS: usize = 20_000;

/// Why it did not work. `said` is what the server wrote, as it is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Trouble {
    pub why: &'static str,
    pub status: u16,
    pub said: String,
    pub wait: Option<u64>,
    /// What became of the one-time token, if it was about one.
    pub token: Option<Used>,
}
pub fn trouble(why: &'static str) -> Trouble {
    Trouble { why, ..Default::default() }
}

#[derive(Default)]
pub struct State {
    pub calls: u32,
    /// The last thing that was asked for.
    pub path: String,
    pub trouble: Option<Trouble>,
    /// So many records came. The SDK leaves out in silence what it cannot decrypt.
    pub records: usize,
    /// The same for the folders of `get_folders`.
    pub folders: usize,
    /// Parts of an answer that were no records or folders at all.
    pub broken: usize,
    /// The token is spent, and the answer to it went to the SDK.
    pub is_bound: bool,
    pub token: Used,
}
/// What is known about a one-time token after something did not work.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Used {
    #[default]
    No,
    /// It may have got there, and only the answer did not come back.
    Perhaps,
    Yes,
}

pub struct Wire {
    client: reqwest::blocking::Client,
    front: String,
    binds: bool,
    pub state: Arc<Mutex<State>>,
}
impl Wire {
    /// `binds`: this is about a token. Only then a key for the application may be in the answer.
    pub fn new(host: &str, binds: bool, test: Option<&Test>) -> Option<Wire> {
        if !is_keepers(host) {
            return None;
        }
        let mut b = reqwest::blocking::Client::builder()
            .no_proxy()
            .https_only(true)
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .referer(false)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30));
        if let Some(t) = test {
            b = b.tls_certs_only([reqwest::Certificate::from_pem(t.ca.as_bytes()).ok()?]).resolve(host, t.address);
        }
        Some(Wire { client: b.build().ok()?, front: format!("https://{host}/api/rest/sm/v1/"), binds, state: Default::default() })
    }

    pub fn post(&self, url: String, key: TransmissionKey, ask: EncryptedPayload) -> Result<KsmHttpResponse, KSMRError> {
        self.exchange(&url, &key, &ask).map_err(|t| {
            // The SDK writes texts of its own around this. Nobody reads them.
            self.state.lock().unwrap().trouble.get_or_insert(t);
            KSMRError::HTTPError(String::new())
        })
    }
    fn exchange(&self, url: &str, key: &TransmissionKey, ask: &EncryptedPayload) -> Result<KsmHttpResponse, Trouble> {
        let path = url.strip_prefix(&self.front).filter(|p| ["get_secret", "get_folders", "create_secret", "delete_secret"].contains(p));
        let path = path.ok_or(trouble("internal"))?;
        {
            let mut s = self.state.lock().unwrap();
            // After a token the SDK asks for everything at once. First the configuration has to be saved.
            if s.is_bound {
                return Err(trouble("bound"));
            }
            s.calls += 1;
            s.path = path.into();
            if s.calls > MOST_CALLS {
                return Err(trouble("protocol"));
            }
        }
        let sent = self
            .client
            .post(url)
            .header("Content-Type", "application/octet-stream")
            .header("Accept-Encoding", "identity")
            .header("PublicKeyId", key.public_key_id.as_str())
            .header("TransmissionKey", STANDARD.encode(&key.encrypted_key))
            .header("Authorization", format!("Signature {}", STANDARD.encode(ask.signature.as_bytes())))
            .body(ask.encrypted_payload.clone())
            .send();
        let used = |u| self.state.lock().unwrap().token = u;
        let mut answer = sent.map_err(|e| {
            if !e.is_connect() {
                used(Used::Perhaps);
            }
            trouble(why_of(&e))
        })?;
        let status = answer.status().as_u16();
        // With another number Keeper says why it does not take it. Who else could have sent this one is only certain when it opens with our key.
        if status == 200 || status >= 500 {
            used(Used::Perhaps);
        }
        let mut body = Vec::new();
        let most = if status == 200 { MOST_BYTES } else { 65536 };
        match (&mut answer).take(most + 1).read_to_end(&mut body) {
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.to_string().contains("timed out") => return Err(trouble("timeout")),
            Err(_) => return Err(trouble("network")),
            Ok(_) if body.len() as u64 > most => return Err(Trouble { status, ..trouble("long") }),
            Ok(_) => {}
        }
        if status != 200 {
            return refused(status, &body);
        }
        if body.is_empty() && path == "create_secret" {
            return Ok(KsmHttpResponse::new(200, body, String::new()));
        }
        let plain = CryptoUtils::decrypt_aes(&body, &key.key).map_err(|_| Trouble { status, ..trouble("protocol") })?;
        used(Used::Yes);
        let mut s = self.state.lock().unwrap();
        let clean = if path == "create_secret" {
            // Nobody looks at it. Only somebody with the key could write it.
            json!({})
        } else {
            clean(path, &plain, self.binds, &mut s).ok_or(Trouble { status, ..trouble("protocol") })?
        };
        s.is_bound = self.binds;
        let again = CryptoUtils::encrypt_aes_gcm(clean.to_string().as_bytes(), &key.key, None).map_err(|_| trouble("internal"))?;
        Ok(KsmHttpResponse::new(200, again, String::new()))
    }
}

fn why_of(e: &reqwest::Error) -> &'static str {
    if e.is_timeout() {
        return "timeout";
    }
    // What is wrong with a certificate is somewhere below.
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(x) = next {
        let text = x.to_string();
        // A connection that somebody cuts is complained about with the word TLS as well.
        if ["certificate", "handshake", "corrupt message", "fatal alert", "protocol version"].iter().any(|w| text.contains(w)) {
            return "tls";
        }
        next = x.source();
    }
    "network"
}

/// Everything but 200. One answer the SDK may have: the server wants another one of its keys to be used, and the SDK knows that key.
fn refused(status: u16, body: &[u8]) -> Result<KsmHttpResponse, Trouble> {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let text = |name: &str| v.get(name).and_then(Value::as_str).unwrap_or("").to_string();
    let code = Some(text("result_code")).filter(|c| !c.is_empty()).unwrap_or(text("error"));
    if code == "key" {
        let id = v.get("key_id").map(|k| k.as_str().map(String::from).unwrap_or(k.to_string())).unwrap_or_default();
        if get_keeper_public_keys().contains_key(&id) {
            let n: u64 = id.parse().unwrap_or(0);
            return Ok(KsmHttpResponse::new(status, vec![], json!({"error": "key", "key_id": n, "message": "invalid key id"}).to_string()));
        }
    }
    let why = match (code.as_str(), status) {
        ("throttled", _) | (_, 429) => "throttled",
        ("access_denied", _) => "denied",
        ("invalid_client_version", _) => "version",
        ("", 500..) => "server",
        // Keeper explains every no. This is somebody in front of it, or somebody else.
        ("", _) => "protocol",
        (_, 500..) => "server",
        _ => "refused",
    };
    let mut said = text("message");
    if said.is_empty() {
        said = text("additional_info");
    }
    let said = [code, said].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(": ");
    Err(Trouble { why, status, said: said.chars().take(300).collect(), wait: v.get("retry_after").and_then(Value::as_f64).map(|s| s.clamp(0.0, 86400.0) as u64), token: None })
}

/// The parts of an answer that the SDK needs, each of the kind that it takes for granted.
fn clean(path: &str, plain: &[u8], binds: bool, s: &mut State) -> Option<Value> {
    let Ok(Value::Object(all)) = serde_json::from_slice::<Value>(plain) else { return None };
    let things = |name: &str| match all.get(name) {
        None | Some(Value::Null) => Some(vec![]),
        Some(Value::Array(a)) if a.len() <= MOST_THINGS => Some(a.clone()),
        _ => None,
    };
    if path == "delete_secret" {
        let done = things("records")?.iter().filter_map(|r| texts(r, &["recordUid", "responseCode"], &[])).map(Value::Object).collect::<Vec<_>>();
        return Some(json!({"records": done}));
    }
    let mut out = Map::new();
    if binds {
        // Without this key the token was good for nothing. Whatever else is wrong with the answer is no reason to throw it away: it comes only once.
        let key = all.get("encryptedAppKey").and_then(Value::as_str).filter(|k| bytes_of(k).is_some_and(|b| b.len() == 60))?;
        out.insert("encryptedAppKey".into(), key.trim_end_matches('=').into());
        // Without this one the configuration is good for reading. That is better than none: the token is spent.
        if let Some(k) = all.get("appOwnerPublicKey").and_then(Value::as_str).filter(|k| is_point(k)) {
            out.insert("appOwnerPublicKey".into(), k.trim_end_matches('=').into());
        }
        out.insert("records".into(), json!([]));
        out.insert("folders".into(), json!([]));
        return Some(out.into());
    }
    let folders = things("folders")?;
    if path == "get_folders" {
        let good: Vec<Value> = folders.iter().filter_map(|f| texts(f, &["folderUid", "folderKey"], &["parent", "data"])).map(Value::Object).collect();
        s.broken += folders.len() - good.len();
        s.folders = good.len();
        out.insert("folders".into(), good.into());
        return Some(out.into());
    }
    s.records = 0;
    let records = |all: Vec<Value>, s: &mut State| -> Vec<Value> {
        s.records += all.len();
        all.iter().filter_map(record).collect()
    };
    out.insert("records".into(), records(things("records")?, s).into());
    let mut good = vec![];
    for f in &folders {
        let inside = match f.get("records") {
            Some(Value::Array(a)) if a.len() <= MOST_THINGS => a.clone(),
            None | Some(Value::Null) => vec![],
            _ => return None,
        };
        let inside = records(inside, s);
        match texts(f, &["folderUid", "folderKey"], &["parent", "data"]) {
            Some(mut one) => {
                one.insert("records".into(), inside.into());
                good.push(Value::Object(one));
            }
            None => s.broken += 1,
        }
    }
    out.insert("folders".into(), good.into());
    Some(out.into())
}
/// Its files stay out: bssh has no use for them.
fn record(r: &Value) -> Option<Value> {
    let mut out = texts(r, &["recordUid", "data"], &["recordKey", "innerFolderUid"])?;
    if let Some(b) = r.get("isEditable").and_then(Value::as_bool) {
        out.insert("isEditable".into(), b.into());
    }
    Some(out.into())
}
/// These texts of an object: `None` if one that has to be there is missing, or one is not what its name says.
fn texts(from: &Value, needed: &[&str], others: &[&str]) -> Option<Map<String, Value>> {
    let mut out = Map::new();
    for name in needed.iter().chain(others) {
        let ok = |s: &str| match *name {
            "recordUid" | "folderUid" => is_uid(s),
            "parent" | "innerFolderUid" => s.is_empty() || is_uid(s),
            "responseCode" => true,
            _ => bytes_of(s).is_some(),
        };
        match from.get(*name) {
            Some(Value::String(s)) if ok(s) => drop(out.insert(name.to_string(), s.clone().into())),
            None | Some(Value::Null) if others.contains(name) => {}
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn got(path: &str, v: Value, binds: bool) -> (Option<Value>, State) {
        let mut s = State::default();
        (clean(path, v.to_string().as_bytes(), binds, &mut s), s)
    }

    #[test]
    fn only_what_is_needed_goes_on() {
        let v = json!({
            "encryptedAppKey": "AAAA", "expiresOn": "x", "warnings": [1], "appData": 5,
            "records": [{"recordUid": "a-_1", "recordKey": "AAAA", "data": "AAAA", "isEditable": true, "files": [{"fileUid": 1}], "revision": "x"}],
            "folders": [{"folderUid": "F", "folderKey": "AAAA", "records": [{"recordUid": "b", "data": "AAAA", "isEditable": 1}]}],
        });
        let (out, s) = got("get_secret", v, false);
        assert_eq!(out.unwrap(), json!({
            "records": [{"recordUid": "a-_1", "recordKey": "AAAA", "data": "AAAA", "isEditable": true}],
            "folders": [{"folderUid": "F", "folderKey": "AAAA", "records": [{"recordUid": "b", "data": "AAAA"}]}],
        }));
        assert_eq!((s.records, s.broken), (2, 0));
    }

    #[test]
    fn broken_parts_are_counted_and_never_reach_the_sdk() {
        let v = json!({
            "records": [{}, 5, {"recordUid": "a\"b", "data": "AAAA"}, {"recordUid": "a", "data": "?"}, {"recordUid": "a", "data": 5}, {"recordUid": "x".repeat(65), "data": ""}],
            "folders": [{"folderUid": "F", "folderKey": "???", "records": [{"recordUid": "b", "data": "AAAA"}]}, 7],
        });
        let (out, s) = got("get_secret", v, false);
        assert_eq!(out.unwrap(), json!({"records": [], "folders": []}));
        assert_eq!((s.records, s.broken), (7, 2));
        // Nothing at all is an application without anything in it.
        assert_eq!(got("get_secret", json!({}), false).0.unwrap(), json!({"records": [], "folders": []}));
        for v in [json!([]), json!(5), json!({"records": 5}), json!({"folders": {}}), json!({"folders": [{"records": "x"}]})] {
            assert!(got("get_secret", v, false).0.is_none());
        }
    }

    #[test]
    fn a_token_brings_the_key_and_nothing_else() {
        let (key, owner) = (STANDARD.encode([1u8; 60]), STANDARD.encode([4u8; 65]));
        // What else is in it does not matter, and is no reason to throw the key away.
        for more in [json!({"folders": 5}), json!({"records": [{"recordUid": "a", "data": "AAAA"}]}), json!({"records": "x", "folders": [7]})] {
            let mut all = json!({"encryptedAppKey": key, "appOwnerPublicKey": owner});
            all.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            assert_eq!(got("get_secret", all, true).0.unwrap(), json!({"encryptedAppKey": key, "appOwnerPublicKey": owner.trim_end_matches('='), "records": [], "folders": []}));
        }
        // A key of the owner in another form, which the SDK cannot use. The other key is still good.
        for k in [json!(STANDARD.encode([2u8; 33])), json!(STANDARD.encode([0x30u8; 91])), json!("BAAA"), json!("%%%"), json!(""), json!(7), Value::Null] {
            let (out, _) = got("get_secret", json!({"encryptedAppKey": key, "appOwnerPublicKey": k}), true);
            assert_eq!(out.unwrap(), json!({"encryptedAppKey": key, "records": [], "folders": []}), "{k}");
        }
        assert!(got("get_secret", json!({"records": []}), true).0.is_none());
        assert!(got("get_secret", json!({"encryptedAppKey": "AAAA"}), true).0.is_none());
    }

    #[test]
    fn what_the_server_says_when_it_says_no() {
        let one = |status, body: &str| refused(status, body.as_bytes()).err().map(|t| (t.why, t.said));
        assert_eq!(one(403, r#"{"error":"access_denied","message":"Signature is invalid"}"#), Some(("denied", "access_denied: Signature is invalid".into())));
        assert_eq!(one(403, r#"{"error":"throttled","retry_after":12.5}"#), Some(("throttled", "throttled".into())));
        assert_eq!(refused(403, br#"{"error":"throttled","retry_after":12.5}"#).err().unwrap().wait, Some(12));
        assert_eq!(one(400, r#"{"result_code":"invalid_client_version","additional_info":"x"}"#), Some(("version", "invalid_client_version: x".into())));
        assert_eq!(one(400, r#"{"error":"invalid"}"#), Some(("refused", "invalid".into())));
        assert_eq!(one(403, "<html>"), Some(("protocol", "".into())));
        assert_eq!(one(302, ""), Some(("protocol", "".into())));
        assert_eq!(one(502, "<html>"), Some(("server", "".into())));
        // Another key of the server that the SDK knows, and one that nobody knows.
        let ok = refused(401, br#"{"error":"key","key_id":7,"message":"\u001b[2J"}"#).unwrap();
        assert_eq!(ok.http_response.unwrap(), r#"{"error":"key","key_id":7,"message":"invalid key id"}"#);
        assert_eq!(one(401, r#"{"error":"key","key_id":4711}"#), Some(("refused", "key".into())));
    }

    #[test]
    fn no_client_for_another_host() {
        assert!(Wire::new("evil.example", false, None).is_none());
    }
}
