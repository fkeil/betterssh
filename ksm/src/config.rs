//! The configuration of an application in Keeper, and the token that is good for one. The host in them decides where secrets go, so it has to be
//! one of Keeper's own.

use base64::{Engine, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD};
use keeper_secrets_manager_core::config_keys::ConfigKeys;
use keeper_secrets_manager_core::constants::{get_keeper_public_keys, get_keeper_servers};
use keeper_secrets_manager_core::enums::KvStoreType;
use keeper_secrets_manager_core::storage::{InMemoryKeyValueStorage, KeyValueStorage};
use serde_json::{Map, Value};

/// What is kept of a configuration, in this order. Everything else in it is left out.
const PARTS: [&str; 7] = ["hostname", "clientId", "privateKey", "appKey", "appOwnerPublicKey", "serverPublicKeyId", "serverPublicKey"];
const MOST: usize = 8192;
/// The government's service of its own: only there the key of the server may come along with the token.
const APART: &str = "il5.keepersecurity.us";

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Bad {
    /// Neither a token nor a configuration.
    Neither,
    /// It could be a token, but does not say which region it is for.
    NoRegion,
    /// It is for a host that is not Keeper's.
    Region,
    /// A configuration that was never bound.
    Unbound,
    /// A configuration with something in it that cannot be right.
    Damaged,
}

/// A server for tests on this computer, and never another one.
pub struct Test {
    pub address: std::net::SocketAddr,
    pub ca: String,
    pub key: String,
}
impl Test {
    pub fn read(v: &Value) -> Option<Test> {
        let text = |name: &str| v.get(name)?.as_str().map(String::from);
        let address: std::net::SocketAddr = text("address")?.parse().ok()?;
        if !address.ip().is_loopback() || address.port() == 0 {
            return None;
        }
        Some(Test { address, ca: text("ca")?, key: text("key").filter(|k| is_point(k))? })
    }
}

pub fn bytes_of(s: &str) -> Option<Vec<u8>> {
    let plain: String = s.trim_end_matches('=').chars().map(|c| match c { '+' => '-', '/' => '_', c => c }).collect();
    URL_SAFE_NO_PAD.decode(plain).ok()
}
/// A public key of P-256, in the only form that the SDK can use.
pub fn is_point(s: &str) -> bool {
    bytes_of(s).is_some_and(|b| b.len() == 65 && b[0] == 4)
}
pub fn is_uid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}
pub fn is_keepers(host: &str) -> bool {
    get_keeper_servers().values().any(|h| *h == host)
}

#[derive(Debug)]
pub struct Token {
    pub host: String,
    /// As the SDK takes it.
    pub text: String,
}
impl Token {
    /// `EU:key`, and for the one region with a key of its own `IL5:key:number:its key`.
    pub fn read(s: &str) -> Result<Token, Bad> {
        let s = s.trim();
        let parts: Vec<&str> = s.split(':').collect();
        let is_key = |k: &str| bytes_of(k).is_some_and(|b| b.len() == 32);
        if parts.len() == 1 {
            return Err(if is_key(s) { Bad::NoRegion } else { Bad::Neither });
        }
        if !is_key(parts[1]) {
            return Err(Bad::Neither);
        }
        // The SDK takes any other word for the name of a host.
        let Some(host) = get_keeper_servers().get(parts[0].to_uppercase().as_str()).map(|h| h.to_string()) else { return Err(Bad::Region) };
        let is_apart = host == APART;
        if !(parts.len() == 2 || is_apart && parts.len() == 4 && is_number(parts[2]) && is_point(parts[3])) {
            return Err(Bad::Neither);
        }
        Ok(Token { host, text: s.to_string() })
    }
}
fn is_number(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4 && s.bytes().all(|c| c.is_ascii_digit())
}

pub struct Config {
    pub host: String,
    parts: Map<String, Value>,
}
impl Config {
    /// base64 of JSON, as Keeper's programs show it and take it.
    pub fn read(s: &str) -> Result<Config, Bad> {
        let s = s.trim();
        if s.len() > MOST {
            return Err(Bad::Neither);
        }
        let Some(Value::Object(all)) = bytes_of(s).and_then(|b| serde_json::from_slice(&b).ok()) else { return Err(Bad::Neither) };
        Self::of(&all)
    }
    fn of(all: &Map<String, Value>) -> Result<Config, Bad> {
        let mut parts = Map::new();
        for name in PARTS {
            match all.get(name) {
                None | Some(Value::Null) => {}
                Some(Value::String(s)) if s.trim().is_empty() => {}
                Some(Value::String(s)) => drop(parts.insert(name.into(), s.trim().into())),
                Some(Value::Number(n)) if name == "serverPublicKeyId" => drop(parts.insert(name.into(), n.to_string().into())),
                Some(_) => return Err(Bad::Damaged),
            }
        }
        let host = parts.get("hostname").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        if !host.is_empty() {
            parts.insert("hostname".into(), host.clone().into());
        }
        let has = |name: &str, ok: &dyn Fn(&str) -> bool| parts.get(name).and_then(Value::as_str).map(ok);
        if has("hostname", &|_| true).is_none() || has("clientId", &|_| true).is_none() {
            return Err(Bad::Neither);
        }
        if has("appKey", &|_| true).is_none() {
            return Err(Bad::Unbound);
        }
        if !is_keepers(&host) {
            return Err(Bad::Region);
        }
        let is_right = has("clientId", &|s| bytes_of(s).is_some_and(|b| b.len() == 64)) == Some(true)
            && has("appKey", &|s| bytes_of(s).is_some_and(|b| b.len() == 32)) == Some(true)
            && has("privateKey", &|s| bytes_of(s).is_some_and(|b| b.len() > 32 && b.len() < 512)) == Some(true)
            && has("appOwnerPublicKey", &is_point) != Some(false)
            && has("serverPublicKeyId", &is_number) != Some(false)
            && has("serverPublicKey", &is_point) != Some(false);
        if !is_right || host != APART && parts.contains_key("serverPublicKey") {
            return Err(Bad::Damaged);
        }
        // Without this number the SDK takes its own newest key, and writes that down.
        if !parts.contains_key("serverPublicKey") && has("serverPublicKeyId", &|id| get_keeper_public_keys().contains_key(id)) == Some(false) {
            parts.remove("serverPublicKeyId");
        }
        Ok(Config { host, parts })
    }
    /// What the SDK has after it was bound.
    pub fn bound(from: &KvStoreType) -> Result<Config, Bad> {
        let mut all = Map::new();
        for name in PARTS {
            // A key for tests stays out of it, too.
            let of_own = name == "serverPublicKey" && from.get(ConfigKeys::KeyHostname).ok().flatten().as_deref() != Some(APART);
            if let Some(v) = ConfigKeys::key_from_str(name).and_then(|k| from.get(k).ok().flatten()).filter(|_| !of_own) {
                all.insert(name.into(), v.into());
            }
        }
        Self::of(&all)
    }
    /// The same again, with nothing in it that is not needed.
    pub fn text(&self) -> String {
        let all: Vec<String> = PARTS.iter().filter_map(|n| self.parts.get(*n).map(|v| format!("{}:{}", Value::from(*n), v))).collect();
        STANDARD.encode(format!("{{{}}}", all.join(",")))
    }
    pub fn can_create(&self) -> bool {
        self.parts.contains_key("appOwnerPublicKey")
    }
    pub fn store(&self, test: Option<&Test>) -> Option<KvStoreType> {
        let mut s = empty_store()?;
        for (name, v) in &self.parts {
            s.set(ConfigKeys::key_from_str(name)?, v.as_str()?.to_string()).ok()?;
        }
        with_test(s, test)
    }
}
/// The SDK would make a file if it got nothing.
pub fn empty_store() -> Option<KvStoreType> {
    Some(KvStoreType::InMemory(InMemoryKeyValueStorage::new(None).ok()?))
}
pub fn with_test(mut s: KvStoreType, test: Option<&Test>) -> Option<KvStoreType> {
    if let Some(t) = test {
        s.set(ConfigKeys::KeyServerPublicKey, t.key.clone()).ok()?;
        s.set(ConfigKeys::KeyServerPublicKeyId, "1".into()).ok()?;
    }
    Some(s)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn some() -> Value {
        serde_json::json!({
            "hostname": "keepersecurity.eu", "clientId": STANDARD.encode([7u8; 64]), "privateKey": STANDARD.encode([1u8; 138]), "appKey": STANDARD.encode([2u8; 32]),
            "appOwnerPublicKey": STANDARD.encode([4u8; 65]), "serverPublicKeyId": "10",
        })
    }
    fn read(v: &Value) -> Result<Config, Bad> {
        Config::read(&STANDARD.encode(v.to_string()))
    }
    fn with(name: &str, v: Value) -> Value {
        let mut all = some();
        all[name] = v;
        all
    }

    #[test]
    fn a_configuration_comes_back_as_it_was() {
        let c = read(&some()).unwrap();
        assert_eq!(c.host, "keepersecurity.eu");
        assert!(c.can_create());
        let text = c.text();
        // Windows keeps 2560 bytes for one password at most.
        assert!(text.len() < 900, "{}", text.len());
        assert_eq!(Config::read(&text).unwrap().text(), text);
        assert_eq!(Config::read(&format!(" {}\n", text.trim_end_matches('='))).unwrap().text(), text);
        let v: Value = serde_json::from_slice(&STANDARD.decode(&text).unwrap()).unwrap();
        assert_eq!(v, some());
        let store = c.store(None).unwrap();
        assert_eq!(store.get(ConfigKeys::KeyAppKey).unwrap().unwrap(), some()["appKey"].as_str().unwrap());
        assert_eq!(store.get(ConfigKeys::KeyClientKey).unwrap(), None);
    }

    #[test]
    fn what_is_not_needed_is_left_out() {
        let mut all = with("serverPublicKeyId", 7.into());
        all["clientKey"] = "x".into();
        all["bat"] = "y".into();
        all["more"] = serde_json::json!({"a": 1});
        let v: Value = serde_json::from_slice(&STANDARD.decode(read(&all).unwrap().text()).unwrap()).unwrap();
        assert_eq!(v, with("serverPublicKeyId", "7".into()));
        // One that this SDK does not know, so it takes its own.
        assert!(!read(&with("serverPublicKeyId", "99".into())).unwrap().parts.contains_key("serverPublicKeyId"));
    }

    #[test]
    fn only_the_hosts_of_keeper() {
        for host in ["keepersecurity.com", "KEEPERSECURITY.EU", "govcloud.keepersecurity.us", "keepersecurity.jp"] {
            assert_eq!(read(&with("hostname", host.into())).unwrap().host, host.to_lowercase());
        }
        for host in ["evil.example", "keepersecurity.eu.evil.example", "keepersecurity.eu:444", "keepersecurity.eu/x", "x@keepersecurity.eu", "127.0.0.1", "EU", "https://keepersecurity.eu"] {
            assert_eq!(read(&with("hostname", host.into())).err(), Some(Bad::Region), "{host}");
        }
        let key = URL_SAFE_NO_PAD.encode([9u8; 32]);
        for (region, host) in [("US", "keepersecurity.com"), ("eu", "keepersecurity.eu"), ("AU", "keepersecurity.com.au"), ("CA", "keepersecurity.ca")] {
            assert_eq!(Token::read(&format!("{region}:{key}\n")).unwrap().host, host);
        }
        assert_eq!(Token::read(&format!("evil.example:{key}")).err(), Some(Bad::Region));
        assert_eq!(Token::read(&format!("keepersecurity.eu:{key}")).err(), Some(Bad::Region));
        assert_eq!(Token::read(&key).err(), Some(Bad::NoRegion));
    }

    #[test]
    fn a_key_of_the_server_only_where_it_belongs() {
        let point = STANDARD.encode([4u8; 65]);
        assert_eq!(read(&with("serverPublicKey", point.clone().into())).err(), Some(Bad::Damaged));
        let mut all = with("serverPublicKey", point.clone().into());
        all["hostname"] = APART.into();
        assert!(read(&all).unwrap().parts.contains_key("serverPublicKey"));
        let key = URL_SAFE_NO_PAD.encode([9u8; 32]);
        assert!(Token::read(&format!("IL5:{key}:3:{point}")).is_ok());
        assert!(Token::read(&format!("EU:{key}:3:{point}")).is_err());
        assert!(Token::read(&format!("IL5:{key}:3:{}", STANDARD.encode([5u8; 65]))).is_err());
    }

    #[test]
    fn anything_else_is_refused() {
        for s in ["", " ", "EU:", "EU:short", "hello", "{}", "e30=", "AAAA", ":::"] {
            assert_eq!(Config::read(s).err(), Some(Bad::Neither), "{s}");
            assert!(Token::read(s).is_err(), "{s}");
        }
        assert_eq!(read(&with("appKey", Value::Null)).err(), Some(Bad::Unbound));
        for (name, v) in [("appKey", "AAAA"), ("clientId", "AAAA"), ("privateKey", "?"), ("appOwnerPublicKey", "AAAA"), ("serverPublicKeyId", "x")] {
            assert_eq!(read(&with(name, v.into())).err(), Some(Bad::Damaged), "{name}");
        }
        assert_eq!(read(&with("appKey", 5.into())).err(), Some(Bad::Damaged));
        assert_eq!(read(&with("more", "x".repeat(MOST).into())).err(), Some(Bad::Neither));
    }

    #[test]
    fn a_test_only_on_this_computer() {
        let one = |address: &str| Test::read(&serde_json::json!({"address": address, "ca": "x", "key": STANDARD.encode([4u8; 65])})).is_some();
        assert!(one("127.0.0.1:4433") && one("[::1]:4433"));
        for a in ["10.0.0.1:443", "127.0.0.1:0", "localhost:443", "8.8.8.8:443", "127.0.0.1"] {
            assert!(!one(a), "{a}");
        }
    }
}
