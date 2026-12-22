//! A directory in memory for tests. It answers where a real server would, so
//! pooling, retries and refused binds all run for real.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use ldap3::{Scope, SearchEntry};

use crate::ldap::conn::{Conn, Outcome, SearchRequest, Start};
use crate::ldap::revision::DIRECTORY_REVISION_ATTR;

/// What goes wrong until the fault is taken away again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The server does not answer.
    Down,
    /// New binds are refused; open connections keep working.
    BindRefused,
    /// Searches for groups are refused, searches for users work.
    GroupsRefused,
    /// Whole-tree searches from the directory root are refused.
    RootRefused,
    /// Whole-tree searches hit the server's size limit.
    Truncated,
}

struct Entry {
    dn: String,
    attrs: Vec<(String, Vec<String>)>,
}

#[derive(Default)]
struct State {
    entries: Vec<Entry>,
    revision: Option<String>,
    fault: Option<Fault>,
    starts: u64,
    binds: usize,
    searches: Vec<String>,
}

pub struct FakeDirectory {
    root: String,
    state: Mutex<State>,
}

impl FakeDirectory {
    /// `root` is the base DN, such as `dc=t`.
    pub fn new(root: &str) -> Self {
        Self { root: root.to_string(), state: Mutex::new(State::default()) }
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Adds an entry, or replaces the one with this DN.
    pub fn put(&self, dn: &str, attrs: &[(&str, &[&str])]) {
        let attrs = attrs
            .iter()
            .map(|(name, values)| {
                (name.to_string(), values.iter().map(|v| v.to_string()).collect())
            })
            .collect();
        self.remove(dn);
        self.state().entries.push(Entry { dn: dn.to_string(), attrs });
    }

    pub fn remove(&self, dn: &str) {
        self.state().entries.retain(|e| !e.dn.eq_ignore_ascii_case(dn));
    }

    /// A user in `ou=people` whose memberOf names `groups` in `ou=groups`.
    pub fn put_user(&self, id: &str, uid: i32, gid: i32, groups: &[&str]) {
        self.put_user_in("people", id, uid, gid, groups);
    }

    pub fn put_user_in(&self, ou: &str, id: &str, uid: i32, gid: i32, groups: &[&str]) {
        let groups: Vec<String> =
            groups.iter().map(|g| format!("cn={g},ou=groups,{}", self.root)).collect();
        let groups: Vec<&str> = groups.iter().map(String::as_str).collect();
        self.put(
            &format!("uid={id},ou={ou},{}", self.root),
            &[
                ("objectClass", &["posixAccount"]),
                ("uid", &[id]),
                ("uidNumber", &[&uid.to_string()]),
                ("gidNumber", &[&gid.to_string()]),
                ("krbPrincipalName", &[&format!("{id}@EX.COM")]),
                ("memberOf", &groups),
            ],
        );
    }

    pub fn put_group(&self, name: &str, gid: i32, members: &[&str]) {
        let members: Vec<String> =
            members.iter().map(|m| format!("uid={m},ou=people,{}", self.root)).collect();
        let members: Vec<&str> = members.iter().map(String::as_str).collect();
        self.put(
            &format!("cn={name},ou=groups,{}", self.root),
            &[
                ("objectClass", &["posixGroup"]),
                ("cn", &[name]),
                ("gidNumber", &[&gid.to_string()]),
                ("member", &members),
            ],
        );
    }

    /// None is a server without the attribute.
    pub fn set_revision(&self, revision: Option<&str>) {
        self.state().revision = revision.map(str::to_string);
    }

    pub fn set_fault(&self, fault: Option<Fault>) {
        self.state().fault = fault;
    }

    /// Closes every open connection, as a server restart does.
    pub fn restart(&self) {
        self.state().starts += 1;
    }

    /// Binds sent so far, refused ones included.
    pub fn binds(&self) -> usize {
        self.state().binds
    }

    /// Searches since the last call, each as `base scope filter`.
    pub fn take_searches(&self) -> Vec<String> {
        std::mem::take(&mut self.state().searches)
    }

    pub(super) fn answer(&self, start: Start, request: &SearchRequest) -> Outcome {
        let mut state = self.state();
        let down = state.fault == Some(Fault::Down);
        match start {
            Start::Pooled(Conn::Fake(made)) if made == state.starts && !down => {}
            Start::Pooled(_) => return Outcome::Broken("search: connection closed".into()),
            Start::Fresh(_) if down => return Outcome::Broken("connect: refused".into()),
            Start::Fresh(_) => {
                state.binds += 1;
                if state.fault == Some(Fault::BindRefused) {
                    return Outcome::BindRefused("bind refused: invalidCredentials".into());
                }
            }
        }
        let conn = Conn::Fake(state.starts);
        let SearchRequest { base, scope, filter, attrs } = request;
        state.searches.push(format!("{base} {scope:?} {filter}"));

        let whole_tree = *scope == Scope::Subtree;
        let refused = match state.fault {
            Some(Fault::GroupsRefused) => filter.contains("posixGroup"),
            Some(Fault::RootRefused) => whole_tree && base.eq_ignore_ascii_case(&self.root),
            Some(Fault::Truncated) => whole_tree,
            _ => false,
        };
        if refused {
            return Outcome::Rejected("search: refused".into(), conn);
        }

        let mut root = Entry {
            dn: self.root.clone(),
            attrs: vec![("objectClass".into(), vec!["domain".into()])],
        };
        if let Some(revision) = &state.revision {
            root.attrs.push((DIRECTORY_REVISION_ATTR.into(), vec![revision.clone()]));
        }
        let found: Vec<SearchEntry> = std::iter::once(&root)
            .chain(&state.entries)
            .filter(|e| in_scope(&e.dn, base, *scope) && matches(filter, e))
            .map(|e| project(e, attrs))
            .collect();
        if found.is_empty() && *scope == Scope::Base {
            return Outcome::Rejected("search: noSuchObject".into(), conn);
        }
        Outcome::Answered(found, conn)
    }
}

fn in_scope(dn: &str, base: &str, scope: Scope) -> bool {
    let (dn, base) = (dn.to_lowercase(), base.to_lowercase());
    dn == base || (scope == Scope::Subtree && dn.ends_with(&format!(",{base}")))
}

/// Equality, presence and `&`: all that the resolver sends.
fn matches(filter: &str, entry: &Entry) -> bool {
    let inner = filter.strip_prefix('(').and_then(|f| f.strip_suffix(')')).unwrap_or(filter);
    if let Some(list) = inner.strip_prefix('&') {
        return clauses(list).into_iter().all(|c| matches(c, entry));
    }
    let Some((attr, want)) = inner.split_once('=') else {
        return false;
    };
    entry
        .attrs
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(attr))
        .flat_map(|(_, values)| values)
        .any(|v| want == "*" || v.eq_ignore_ascii_case(want))
}

/// Splits `(a=1)(b=2)` at its top level.
fn clauses(list: &str) -> Vec<&str> {
    let (mut out, mut depth, mut from) = (Vec::new(), 0usize, 0usize);
    for (i, c) in list.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    from = i;
                }
                depth += 1;
            }
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    out.push(&list[from..=i]);
                }
            }
            _ => {}
        }
    }
    out
}

/// Only what was asked for, so a test fails when an attribute is forgotten.
fn project(entry: &Entry, wanted: &[String]) -> SearchEntry {
    let attrs: HashMap<String, Vec<String>> = entry
        .attrs
        .iter()
        .filter(|(name, _)| wanted.iter().any(|w| w.eq_ignore_ascii_case(name)))
        .cloned()
        .collect();
    SearchEntry { dn: entry.dn.clone(), attrs, bin_attrs: HashMap::new() }
}
