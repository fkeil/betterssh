//! What bssh can ask for. Each is one question and one answer.

use crate::config::{Bad, Config, Test, Token, empty_store, is_uid, with_test};
use crate::wire::{State, Trouble, Used, Wire, trouble};
use keeper_secrets_manager_core::cache::KSMCache;
use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
use keeper_secrets_manager_core::dto::{KeeperField, Record};
use keeper_secrets_manager_core::dto::dtos::RecordCreate;
use keeper_secrets_manager_core::enums::KvStoreType;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

pub const TARGET: &str = "bssh.target";

pub fn answer(ask: &Value, test: Option<&Test>) -> Value {
    match done(ask, test) {
        Ok(mut out) => {
            out.insert("ok".into(), true.into());
            out.into()
        }
        Err(t) => {
            let mut out = json!({"ok": false, "why": t.why});
            if t.status > 0 {
                out["status"] = t.status.into();
            }
            if !t.said.is_empty() {
                out["said"] = t.said.into();
            }
            if let Some(s) = t.wait {
                out["wait"] = s.into();
            }
            if let Some(u) = t.token {
                out["token"] = match u { Used::No => "good", Used::Perhaps => "perhaps", Used::Yes => "used" }.into();
            }
            out
        }
    }
}

type Out = Result<Map<String, Value>, Trouble>;
fn map(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}
fn bad(b: Bad) -> Trouble {
    trouble(match b {
        Bad::Neither => "form",
        Bad::NoRegion => "noregion",
        Bad::Region => "region",
        Bad::Unbound => "unbound",
        Bad::Damaged => "damaged",
    })
}

fn done(ask: &Value, test: Option<&Test>) -> Out {
    let text = |name: &str| ask.get(name).and_then(Value::as_str).unwrap_or("");
    let uid = |name: &str| Some(text(name)).filter(|s| is_uid(s)).ok_or(trouble("internal"));
    match text("do") {
        "hello" => Ok(map(json!({"version": env!("CARGO_PKG_VERSION")}))),
        // Without the network: what somebody has typed, and where it would go.
        "look" => match Config::read(text("text")) {
            Ok(c) => Ok(map(json!({"kind": "configuration", "host": c.host, "config": c.text(), "creates": c.can_create()}))),
            Err(Bad::Neither) => Token::read(text("text")).map(|t| map(json!({"kind": "token", "host": t.host}))).map_err(bad),
            Err(e) => Err(bad(e)),
        },
        "bind" => bind(&Token::read(text("token")).map_err(bad)?, test),
        "folders" => Session::open(text("config"), test)?.folders(),
        "list" => Session::open(text("config"), test)?.list(ask.get("title").and_then(Value::as_str)),
        "read" => Session::open(text("config"), test)?.read(uid("uid")?),
        "create" => {
            let config = Config::read(text("config")).map_err(bad)?;
            let creates = config.can_create();
            Session::with(config, test)?.create(uid("folder")?, ask.get("record").unwrap_or(&Value::Null), creates)
        }
        "delete" => Session::open(text("config"), test)?.delete(uid("uid")?),
        _ => Err(trouble("internal")),
    }
}

struct Session {
    sm: SecretsManager,
    state: Arc<Mutex<State>>,
}
impl Session {
    fn open(config: &str, test: Option<&Test>) -> Result<Session, Trouble> {
        Self::with(Config::read(config).map_err(bad)?, test)
    }
    fn with(c: Config, test: Option<&Test>) -> Result<Session, Trouble> {
        Self::new(String::new(), &c.host, c.store(test).ok_or(trouble("internal"))?, false, test)
    }
    fn new(token: String, host: &str, store: KvStoreType, binds: bool, test: Option<&Test>) -> Result<Session, Trouble> {
        let wire = Wire::new(host, binds, test).ok_or(trouble("internal"))?;
        let state = wire.state.clone();
        // The config is never `None` here: then the SDK would take one from a variable or a file.
        let mut o = ClientOptions::new(token, store, log::Level::Error, Some(host.into()), Some(false), None, KSMCache::None);
        o.set_custom_post_function(move |url, key, ask| wire.post(url, key, ask));
        // The only thing that can be wrong here is a private key that is none.
        let sm = SecretsManager::new(o).map_err(|_| trouble("damaged"))?;
        Ok(Session { sm, state })
    }
    /// Why the SDK failed. Its own texts may have parts of an answer in them, and stay here.
    fn why(&self) -> Trouble {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.trouble.clone().unwrap_or(trouble(if s.calls == 0 { "damaged" } else { "protocol" }))
    }
    /// The same for something that changes a folder: whoever may read it and not write gets a word of their own.
    fn why_not(&self) -> Trouble {
        let t = self.why();
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if t.why == "denied" && s.path != "get_folders" && s.path != "get_secret" { Trouble { why: "readonly", ..t } } else { t }
    }
    /// The records, each once, and how many there are that nobody can read.
    fn records(&mut self, uids: Vec<String>) -> Result<(Vec<Record>, usize), Trouble> {
        let all = self.sm.get_secrets(uids).map_err(|_| self.why())?;
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let unreadable = s.records.saturating_sub(all.len()) + s.broken;
        let mut seen = HashSet::new();
        Ok((all.into_iter().filter(|r| seen.insert(r.uid.clone())).collect(), unreadable))
    }

    /// The folders that something can be saved in, and how many records there are in each. `locked`: so many of them may only be read.
    fn folders(&mut self) -> Out {
        let classic = self.sm.get_folders().map_err(|_| self.why())?;
        let broken = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut s.broken) + s.folders.saturating_sub(classic.len())
        };
        // Those of Keeper Drive are only in the other answer, which has all the records with it.
        let all = self.sm.get_secrets_full_response(vec![]).map_err(|_| self.why())?;
        let mut out: Vec<Value> = vec![];
        let mut add = |uid: &str, parent: &str, name: &str| {
            let inside = all.records.iter().filter(|r| if parent.is_empty() { r.folder_uid == uid } else { r.inner_folder_uid.as_deref() == Some(uid) });
            let (n, locked) = inside.fold((0, 0), |(n, l), r| (n + 1, l + !r.is_editable as u32));
            out.push(json!({"uid": uid, "parent": parent, "name": name, "records": n, "locked": locked}));
        };
        let drive: Vec<_> = all.folders.iter().filter(|f| f.is_drive()).collect();
        for f in classic.iter().filter(|f| !drive.iter().any(|d| d.uid == f.folder_uid)) {
            add(&f.folder_uid, &f.parent_uid, &f.name);
        }
        for f in drive {
            add(&f.uid, "", f.name());
        }
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(map(json!({"folders": out, "records": all.records.len(), "unreadable": s.records.saturating_sub(all.records.len()) + s.broken + broken})))
    }
    /// Without anything secret. `title`: only the records that are called so.
    fn list(&mut self, title: Option<&str>) -> Out {
        let (all, unreadable) = self.records(vec![])?;
        let records: Vec<Value> = all.iter().filter(|r| title.is_none_or(|t| t.trim() == r.title)).map(brief).collect();
        Ok(map(json!({"records": records, "unreadable": unreadable})))
    }
    fn read(&mut self, uid: &str) -> Out {
        let (all, unreadable) = self.records(vec![uid.into()])?;
        let Some(r) = all.iter().find(|r| r.uid == uid) else { return Err(trouble(if unreadable > 0 { "unreadable" } else { "missing" })) };
        let part = |name: &str| r.record_dict.get(name).filter(|v| v.is_array()).cloned().unwrap_or(json!([]));
        let mut out = map(brief(r));
        out.insert("fields".into(), part("fields"));
        out.insert("custom".into(), part("custom"));
        Ok(out)
    }
    fn create(&mut self, folder: &str, record: &Value, creates: bool) -> Out {
        let text = |name: &str| record.get(name).and_then(Value::as_str).unwrap_or("");
        let mut r = RecordCreate::new(text("type"), text("title"), None);
        r.fields = fields(record.get("fields"));
        r.custom = fields(record.get("custom"));
        if r.fields.is_none() || r.custom.is_none() || r.validate().is_err() {
            return Err(trouble("internal"));
        }
        match self.sm.create_secret(folder, r) {
            Ok(uid) => Ok(map(json!({"uid": uid}))),
            Err(_) => {
                let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                // It never got to the point of sending something.
                if s.trouble.is_none() && s.calls > 0 && s.path != "create_secret" {
                    return Err(trouble(if s.path == "get_folders" && !creates { "noowner" } else { "nofolder" }));
                }
                drop(s);
                Err(self.why_not())
            }
        }
    }
    fn delete(&mut self, uid: &str) -> Out {
        let done = self.sm.delete_secret(vec![uid.into()]).map_err(|_| self.why_not())?;
        let code = |r: &std::collections::HashMap<String, Value>| r.get("responseCode").and_then(Value::as_str).unwrap_or("").to_string();
        match done.iter().find(|r| r.get("recordUid").and_then(Value::as_str) == Some(uid)).map(code).as_deref() {
            Some("ok") => Ok(Map::new()),
            Some("access_denied") => Err(Trouble { said: "access_denied".into(), ..trouble("readonly") }),
            Some("not_found" | "doesnt_exist") => Err(trouble("missing")),
            Some(c) => Err(Trouble { said: c.chars().take(100).collect(), ..trouble("refused") }),
            None => Err(trouble("protocol")),
        }
    }
}

/// A token is good once. If nobody knows whether it got there it is sent once more, with the same key of this device: another key would be somebody
/// else to Keeper. A failure says whether the token is still good (`token`), because that is the first thing that somebody wants to know then.
fn bind(t: &Token, test: Option<&Test>) -> Out {
    let store = with_test(empty_store().ok_or(trouble("internal"))?, test).ok_or(trouble("internal"))?;
    let mut s = Session::new(t.text.clone(), &t.host, store, true, test).map_err(|_| trouble("form"))?;
    bound(&mut s).map_err(|why| Trouble { token: Some(s.state.lock().unwrap_or_else(|e| e.into_inner()).token), ..why })
}
fn bound(s: &mut Session) -> Out {
    for go in 0..2 {
        let r = s.sm.get_secrets(vec![]);
        let config = Config::bound(&s.sm.config);
        if let Ok(c) = config {
            return Ok(map(json!({"host": c.host, "config": c.text(), "creates": c.can_create()})));
        }
        // `bound` only keeps the SDK from asking for more, and says nothing about why there is no configuration.
        let why = if r.is_ok() { trouble("protocol") } else { Some(s.why()).filter(|t| t.why != "bound").unwrap_or(trouble("protocol")) };
        if go > 0 || !matches!(why.why, "network" | "timeout") {
            return Err(why);
        }
        s.state.lock().unwrap_or_else(|e| e.into_inner()).trouble = None;
    }
    Err(trouble("internal"))
}

/// `[{"type": "login", "label": "", "value": ["root"]}]`
fn fields(v: Option<&Value>) -> Option<Vec<KeeperField>> {
    let mut out = vec![];
    for f in v?.as_array()? {
        let mut one = KeeperField::new(f.get("type")?.as_str()?, f.get("label").and_then(Value::as_str).map(String::from));
        one.value = f.get("value").filter(|v| v.is_array())?.clone();
        out.push(one);
    }
    Some(out)
}
/// What a record is and what it is for.
fn brief(r: &Record) -> Value {
    let mut targets = vec![];
    for f in r.record_dict.get("custom").and_then(Value::as_array).unwrap_or(&vec![]) {
        if f.get("label").and_then(Value::as_str) == Some(TARGET) {
            targets.extend(f.get("value").and_then(Value::as_array).unwrap_or(&vec![]).iter().filter(|v| v.is_string()).cloned());
        }
    }
    json!({
        "uid": r.uid, "folder": Some(&r.folder_uid).filter(|f| !f.is_empty()), "type": r.record_type, "title": r.title, "editable": r.is_editable, "targets": targets,
    })
}
