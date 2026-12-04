//! Integration tests for lure pack loading, validation, credential linting, and schema sync.

mod support;

use std::fs;
use std::path::Path;

use veil_lure::lure::load_lure_pack;

use support::temp_dir;

#[test]
fn example_packs_load_and_match_lure_pack_schema_requirements() {
    let schema_raw = fs::read_to_string("schemas/lure-pack.v1.schema.json").expect("schema");
    let schema: serde_json::Value = serde_json::from_str(&schema_raw).expect("json");
    assert_eq!(schema["properties"]["schema_version"]["const"], 1);

    for pack_dir in [
        "examples/packs/diagnostic-portal",
        "examples/packs/api-docs-minimal",
    ] {
        let loaded = load_lure_pack(Path::new(pack_dir)).expect("example pack valid");
        assert_eq!(loaded.manifest.schema_version, 1);
        assert_eq!(loaded.warnings, Vec::<String>::new());
    }
}

#[test]
fn rejects_traversal_undefined_placeholder_and_unmarked_credentials() {
    let base = temp_dir("pack_reject");

    // 1. Template path traversal
    let traversal_dir = base.join("traversal");
    fs::create_dir_all(&traversal_dir).expect("mkdir");
    fs::write(
        traversal_dir.join("pack.toml"),
        "schema_version = 1\nname = \"traversal\"\ndescription = \"x\"\n[[pages]]\npath = \"/p\"\ncontent_type = \"text/plain\"\ntemplate = \"../secret.txt\"\n",
    )
    .expect("write");
    assert!(load_lure_pack(&traversal_dir).is_err());

    // 2. Undefined placeholder
    let undef = base.join("undef");
    fs::create_dir_all(&undef).expect("mkdir");
    fs::write(
        undef.join("pack.toml"),
        "schema_version = 1\nname = \"undef\"\ndescription = \"x\"\n[[pages]]\npath = \"/p\"\ncontent_type = \"text/plain\"\ntemplate = \"p.txt\"\n",
    )
    .expect("write");
    fs::write(undef.join("p.txt"), "hello {{vars.missing}}").expect("write tmpl");
    assert!(load_lure_pack(&undef).is_err());

    // 3. Unmarked credential-shaped string rejected
    let cred = base.join("cred");
    fs::create_dir_all(&cred).expect("mkdir");
    fs::write(
        cred.join("pack.toml"),
        "schema_version = 1\nname = \"cred\"\ndescription = \"x\"\n[[pages]]\npath = \"/p\"\ncontent_type = \"text/plain\"\ntemplate = \"p.txt\"\n",
    )
    .expect("write");
    fs::write(cred.join("p.txt"), "aws_access_key = AKIA1234567890ABCDEF").expect("write tmpl");
    assert!(load_lure_pack(&cred).is_err());
}
