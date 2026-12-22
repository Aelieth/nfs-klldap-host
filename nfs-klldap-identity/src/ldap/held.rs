//! The identities of the last good full load. Replaced whole, or not at all.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::krb5::normalize_principal;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldUser {
    pub uid: i32,
    pub gid: i32,
    pub display: String,
    /// Group DNs from memberOf.
    pub member_of: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldGroup {
    pub gid: i32,
    pub display: String,
    pub members: Vec<String>,
}

#[derive(Debug, Default)]
pub(super) struct HeldSet {
    pub users: HashMap<String, HeldUser>,
    pub groups: HashMap<String, HeldGroup>,
    pub user_by_uid: HashMap<i32, String>,
    pub group_by_gid: HashMap<i32, String>,
    /// Whether the list came from the directory root, so custom OUs are in it.
    pub users_from_root: bool,
    pub groups_from_root: bool,
    id_by_principal: HashMap<String, String>,
    /// None is a group known to have no number.
    gid_by_dn: HashMap<String, Option<i32>>,
    gids_by_member: HashMap<String, Vec<i32>>,
}

impl HeldSet {
    pub fn insert_user(&mut self, id: &str, mut user: HeldUser, principals: &[String]) {
        // Sorted, so that the same data in another order is not a change.
        user.member_of.sort_unstable();
        for p in principals.iter().filter(|p| !p.trim().is_empty()) {
            self.id_by_principal.insert(normalize_principal(p), id.to_string());
        }
        self.user_by_uid.insert(user.uid, id.to_string());
        self.users.insert(id.to_string(), user);
    }

    pub fn insert_group(&mut self, name: &str, dn: &str, mut group: HeldGroup) {
        group.members.sort_unstable();
        self.set_group_gid(dn, Some(group.gid));
        for m in &group.members {
            self.gids_by_member.entry(m.to_lowercase()).or_default().push(group.gid);
        }
        self.group_by_gid.insert(group.gid, name.to_string());
        self.groups.insert(name.to_string(), group);
    }

    /// Records the number, or the lack of one, of a group known only by DN.
    pub fn set_group_gid(&mut self, dn: &str, gid: Option<i32>) {
        self.gid_by_dn.insert(dn.to_lowercase(), gid);
    }

    /// Finds a user by login name, else by Kerberos principal.
    pub fn user(&self, name: &str) -> Option<(&str, &HeldUser)> {
        let found = match self.users.get_key_value(name) {
            Some(hit) => Some(hit),
            None => {
                let id = self.id_by_principal.get(&normalize_principal(name))?;
                self.users.get_key_value(id)
            }
        };
        found.map(|(id, user)| (id.as_str(), user))
    }

    pub fn gid_of_group_dn(&self, dn: &str) -> Option<i32> {
        self.gid_by_dn.get(&dn.to_lowercase()).copied().flatten()
    }

    /// Primary gid first, then the rest in order. Joins both directions of a
    /// membership: the user's memberOf and the groups that list one of `names`.
    pub fn gids_of(&self, user: &HeldUser, names: &[&str]) -> Vec<i32> {
        let mut rest: BTreeSet<i32> =
            user.member_of.iter().filter_map(|dn| self.gid_of_group_dn(dn)).collect();
        for name in names {
            if let Some(gids) = self.gids_by_member.get(&name.to_lowercase()) {
                rest.extend(gids.iter().copied());
            }
        }
        rest.remove(&user.gid);
        std::iter::once(user.gid).chain(rest).collect()
    }

    /// Group DNs that users belong to but the group list left out, each once.
    pub fn unlisted_group_dns(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for dn in self.users.values().flat_map(|u| u.member_of.iter()) {
            let key = dn.to_lowercase();
            if !self.gid_by_dn.contains_key(&key) && seen.insert(key) {
                out.push(dn.clone());
            }
        }
        out
    }

    pub fn same_identities(&self, other: &Self) -> bool {
        self.users == other.users
            && self.groups == other.groups
            && self.gid_by_dn == other.gid_by_dn
            && self.id_by_principal == other.id_by_principal
    }

    /// The TEST_REBULK_POPULATE set: `u:name:uid:gid` and `g:name:gid[:m1,m2]`,
    /// split by `;`. Every user is also in `staff` by memberOf.
    #[cfg(feature = "test-support")]
    pub fn from_test_spec(spec: &str) -> Self {
        let mut set = Self::default();
        for tok in spec.split(';') {
            let f: Vec<&str> = tok.split(':').collect();
            if f.len() == 4 && f[0] == "u" {
                if let (Ok(uid), Ok(gid)) = (f[2].parse(), f[3].parse()) {
                    let user = HeldUser {
                        uid,
                        gid,
                        display: f[1].to_string(),
                        member_of: vec!["cn=staff,ou=groups".into()],
                    };
                    set.insert_user(f[1], user, &[]);
                }
            } else if f.len() >= 3 && f[0] == "g" {
                if let Ok(gid) = f[2].parse() {
                    let members = f.get(3).map_or(vec![], |list| {
                        list.split(',').filter(|s| !s.is_empty()).map(String::from).collect()
                    });
                    let group = HeldGroup { gid, display: f[1].to_string(), members };
                    set.insert_group(f[1], &format!("cn={},ou=groups", f[1]), group);
                }
            }
        }
        set
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HeldSet {
        let mut set = HeldSet::default();
        set.insert_group(
            "media",
            "cn=media,ou=groups,dc=t",
            HeldGroup { gid: 3005, display: "media".into(), members: vec!["Alice".into()] },
        );
        set.insert_group(
            "sudo",
            "cn=sudo,ou=groups,dc=t",
            HeldGroup { gid: 3004, display: "sudo".into(), members: vec![] },
        );
        // memberOf names sudo (in another case) and a group without a number.
        let alice = HeldUser {
            uid: 3001,
            gid: 3000,
            display: "Alice".into(),
            member_of: vec!["CN=Sudo,ou=groups,dc=t".into(), "cn=staff,ou=groups,dc=t".into()],
        };
        set.insert_user("alice", alice, &["asmith@T".to_string()]);
        set
    }

    #[test]
    fn gids_join_both_directions_of_membership() {
        let mut set = sample();
        let (id, held) = set.user("asmith@t").expect("found by principal, realm case aside");
        assert_eq!(id, "alice");
        assert_eq!(set.gids_of(held, &[id]), vec![3000, 3004, 3005]);
        assert_eq!(set.unlisted_group_dns(), vec!["cn=staff,ou=groups,dc=t".to_string()]);
        set.set_group_gid("cn=staff,ou=groups,dc=t", None);
        assert!(set.unlisted_group_dns().is_empty(), "known to have no number");
    }

    #[test]
    fn order_is_not_a_change_but_membership_is() {
        let mut other = sample();
        let mut alice = other.users["alice"].clone();
        alice.member_of.reverse();
        other.insert_user("alice", alice.clone(), &[]);
        assert!(sample().same_identities(&other));
        alice.member_of.pop();
        other.insert_user("alice", alice, &[]);
        assert!(!sample().same_identities(&other));
    }
}
