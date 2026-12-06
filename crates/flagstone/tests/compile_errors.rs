//! What the permission macros refuse to compile.

#[test]
fn compile_errors() {
    let t = trybuild::TestCases::new();
    for case in [
        "misspelt_permission",
        "not_async",
        "unknown_argument",
        "missing_argument",
        "bare_list",
        "bad_permission_name",
        "not_an_asset",
        "missing_id",
        "two_tenants",
    ] {
        t.compile_fail(format!("tests/ui/{case}.rs"));
    }
}
