//! ADR 0014: persisted state changes only through its owner.
//!
//! Each list names every function in `store.rs` allowed to write that state,
//! including the known exceptions in ARCHITECTURE's state registry. A new
//! writer fails here until the registry and this list change together.

use std::collections::{BTreeMap, BTreeSet};

const SOURCE: &str = include_str!("store.rs");

/// State tables, an optional column within them, and their allowed writers.
const STATE_WRITERS: &[(&str, Option<&str>, &[&str])] = &[
    (
        "condition_state",
        None,
        &["record_notification_attempt", "upsert_condition_state"],
    ),
    (
        "notification_outbox",
        None,
        &[
            "begin_notification_attempt",
            "cancel_unsent_condition",
            "insert_outbox",
            "record_notification_attempt",
        ],
    ),
    (
        "notification_attempts",
        None,
        &["begin_notification_attempt", "record_notification_attempt"],
    ),
    ("target_runtime_state", None, &["update_runtime_states"]),
    ("state_identity", None, &["commit_run"]),
    (
        "runs",
        Some("exit_code"),
        &["insert_run", "record_notification_attempt"],
    ),
];

/// In-memory latch fields that only the latch owner may assign.
const LATCH_FIELDS: &[&str] = &[
    "state.lifecycle",
    "state.consecutive_active",
    "state.consecutive_clear",
    "state.first_observed_at",
    "state.last_observed_at",
    "state.alert_delivery_state",
    "state.last_transition_run",
    "state.episode_id",
    "evaluation.lifecycle",
    "evaluation.notification_state",
    "evaluation.consecutive_active",
    "evaluation.consecutive_clear",
    "evaluation.first_observed_at",
];
/// `refresh_evaluation` copies a delivery result into a stored report snapshot.
const LATCH_FIELD_WRITERS: &[&str] = &["commit_run", "refresh_evaluation"];

/// Non-test functions of `store.rs`, each with its whitespace-collapsed body.
fn functions() -> BTreeMap<String, String> {
    // Test modules start the tail of the file; test-only helpers before them
    // are scanned with everything else.
    let end = ["\n#[cfg(test)]\n#[path", "\n#[cfg(test)]\nmod "]
        .iter()
        .filter_map(|marker| SOURCE.find(marker))
        .min()
        .expect("store.rs declares its test modules");
    let mut functions: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<(String, Vec<&str>)> = None;
    let mut finish = |current: Option<(String, Vec<&str>)>| {
        if let Some((name, lines)) = current {
            let body = functions.entry(name).or_default();
            body.push(' ');
            body.push_str(&collapse(&lines));
        }
    };
    for line in SOURCE[..end].lines() {
        if let Some(name) = function_name(line) {
            finish(current.take());
            current = Some((name, Vec::new()));
        }
        if let Some((_, lines)) = current.as_mut() {
            lines.push(line);
        }
    }
    finish(current);
    functions
}

fn function_name(line: &str) -> Option<String> {
    let rest = line.trim_start();
    let rest = rest
        .strip_prefix("pub(crate) ")
        .or_else(|| rest.strip_prefix("pub "))
        .unwrap_or(rest);
    let rest = rest.strip_prefix("fn ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

fn collapse(lines: &[&str]) -> String {
    lines
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, PartialEq)]
enum Write {
    Insert,
    Update(Vec<String>),
    Delete,
}

/// Tables written by a body, with the kind of each write.
fn writes(body: &str) -> Vec<(String, Write)> {
    const VERBS: &[&str] = &[
        "INSERT INTO ",
        "INSERT OR IGNORE INTO ",
        "INSERT OR REPLACE INTO ",
        "UPDATE ",
        "DELETE FROM ",
    ];
    let mut found = Vec::new();
    for verb in VERBS {
        for (index, _) in body.match_indices(verb) {
            let rest = &body[index + verb.len()..];
            let table: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            // `ON CONFLICT ... DO UPDATE SET` belongs to its INSERT.
            if table.is_empty() || table == "SET" {
                continue;
            }
            let write = match *verb {
                "UPDATE " => Write::Update({
                    let assignments = rest[table.len()..]
                        .trim_start()
                        .strip_prefix("SET ")
                        .unwrap_or_default();
                    let end = assignments
                        .find(" WHERE")
                        .or_else(|| assignments.find('"'))
                        .unwrap_or(assignments.len());
                    assignments[..end]
                        .split(',')
                        .filter_map(|item| item.split('=').next())
                        .map(|column| column.trim().to_owned())
                        .collect()
                }),
                "DELETE FROM " => Write::Delete,
                _ => Write::Insert,
            };
            found.push((table, write));
        }
    }
    found
}

#[test]
fn only_the_listed_functions_write_persisted_state() {
    let functions = functions();
    for (table, column, allowed) in STATE_WRITERS {
        let writers: BTreeSet<&str> = functions
            .iter()
            .filter(|(_, body)| {
                writes(body).iter().any(|(written, write)| {
                    // Deleting whole rows, as retention does, changes no
                    // column's value.
                    written == table
                        && match (column, write) {
                            (None, _) | (Some(_), Write::Insert) => true,
                            (Some(column), Write::Update(columns)) => {
                                columns.iter().any(|set| set == column)
                            }
                            (Some(_), Write::Delete) => false,
                        }
                })
            })
            .map(|(name, _)| name.as_str())
            .collect();
        let allowed: BTreeSet<&str> = allowed.iter().copied().collect();
        assert_eq!(
            writers,
            allowed,
            "writers of {table}{} differ from ADR 0014's list; update the state \
             registry in ARCHITECTURE and this list together",
            column.map_or_else(String::new, |column| format!(".{column}")),
        );
    }
}

#[test]
fn only_the_listed_functions_assign_latch_fields() {
    let functions = functions();
    let writers: BTreeSet<&str> = functions
        .iter()
        .filter(|(_, body)| {
            LATCH_FIELDS.iter().any(|field| {
                body.match_indices(&format!("{field} = "))
                    .any(|(index, _)| !body[..index].ends_with('.'))
            })
        })
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        writers,
        LATCH_FIELD_WRITERS.iter().copied().collect::<BTreeSet<_>>(),
        "only advance_condition decides latch fields; see ADR 0014",
    );
}

#[test]
fn the_scanner_sees_updates_inserts_and_deletes() {
    let body = collapse(&[
        r#""UPDATE t SET a = ?1, b = ?2 WHERE id = ?3""#,
        r#""INSERT INTO u(x) VALUES (?1) ON CONFLICT(x) DO UPDATE SET x = excluded.x""#,
        r#""DELETE FROM v WHERE id = ?1""#,
    ]);
    let found = writes(&body);
    assert!(found.contains(&(
        "t".to_owned(),
        Write::Update(vec!["a".to_owned(), "b".to_owned()])
    )));
    assert!(found.contains(&("u".to_owned(), Write::Insert)));
    assert!(found.contains(&("v".to_owned(), Write::Delete)));
    assert_eq!(found.len(), 3, "the upsert clause is not a separate write");
}
