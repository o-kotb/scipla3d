//! One job: make adding a migration recompile the crate.
//!
//! `db.rs` embeds `migrations/` at compile time with `sqlx::migrate!`,
//! which is what lets a fresh checkout build with no database and the
//! Pi apply its own schema at startup. The macro tracks the *files* it
//! read, so editing one triggers a rebuild — but a **new** file is
//! referenced by nothing that already exists, so cargo sees no reason to
//! recompile and the binary ships with the previous migration set.
//!
//! That failed silently and exactly once, on migration 0014: the file
//! was on the Pi, the build succeeded, the service restarted, and
//! `_sqlx_migrations` still ended at 13. Nothing in the output said so.
//!
//! Naming the directory here is the fix. Every migration added from now
//! on rebuilds the crate that embeds it.
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
