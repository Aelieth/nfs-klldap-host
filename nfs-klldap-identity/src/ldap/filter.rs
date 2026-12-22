//! LDAP filter escaping for resolver queries (the WebUI delegates via IdLdapResolver).

/// Escape an LDAP filter value.
pub fn escape_ldap_filter(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        match c {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0'..='\x1f' | '\x7f' => out.push_str(&format!("\\{:02x}", c as u32)),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_filter_matches_expected() {
        assert_eq!(escape_ldap_filter("alice"), "alice");
        assert_eq!(escape_ldap_filter("a(b)c*\\"), "a\\28b\\29c\\2a\\5c");
        assert_eq!(escape_ldap_filter("user*name"), "user\\2aname");
        assert_eq!(escape_ldap_filter("a\0b\n"), "a\\00b\\0a");
        assert_eq!(escape_ldap_filter("jürgen"), "jürgen");
    }
}