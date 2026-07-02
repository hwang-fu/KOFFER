//! Compiles the vendored C reference libraries into static libs the harness links: Cisco
//! hash-sigs (LMS/HSS verify) and mlkem-native (formally-verified ML-KEM). Host-only: the
//! firmware build only ever builds the protocol and crypto crates, never this one, so no C
//! reaches the device by construction.

use std::path::Path;

fn main() {
    // Cisco hash-sigs, the `hss_verify.a` object set -- the verify path only, no keygen or sign.
    compile_vendored(
        "vendor/hash-sigs",
        ".",
        &[
            "hss_verify.c",
            "hss_verify_inc.c",
            "hss_common.c",
            "hss_thread_single.c",
            "hss_zeroize.c",
            "lm_common.c",
            "lm_ots_common.c",
            "lm_ots_verify.c",
            "lm_verify.c",
            "endian.c",
            "hash.c",
            "sha256.c",
        ],
        "hash_sigs_verify",
    );

    // The monolithic multilevel unit (`mlkem_native_all.c` includes `mlkem_native.c` once per
    // level) builds all parameter sets with namespaced symbols (`mlkem768_*`, `mlkem1024_*`),
    // portable C backend. The stub satisfies the randombytes() symbol that the randomized API
    // references but the harness never calls.
    compile_vendored(
        "vendor/mlkem-native",
        "mlkem_native",
        &["mlkem_native_all.c", "randombytes_stub.c"],
        "mlkem_native_multilevel",
    );
}

/// Compiles a vendored C static library named `lib` from every file in `sources` under `dir`,
/// with `dir`/`include` on the include path and third-party warnings silenced, plus a rerun
/// trigger on the vendor directory.
fn compile_vendored(dir: &str, include: &str, sources: &[&str], lib: &str) {
    let dir = Path::new(dir);
    let mut build = cc::Build::new();
    build.include(dir.join(include)).warnings(false);
    for source in sources {
        build.file(dir.join(source));
    }
    build.compile(lib);

    println!("cargo:rerun-if-changed={}", dir.display());
}
