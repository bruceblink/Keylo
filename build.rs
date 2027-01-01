fn main() {
    // SQLx embeds migrations at compile time. New files must invalidate the
    // cached migrator even when no existing Rust or SQL file changed.
    println!("cargo:rerun-if-changed=migrations");
}
