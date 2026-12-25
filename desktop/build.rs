fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=assets/TetherBypass.rc");
        println!("cargo:rerun-if-changed=assets/TetherBypass.ico");
        embed_resource::compile_for("assets/TetherBypass.rc", ["tb"], embed_resource::NONE)
            .manifest_required()
            .expect("failed to embed the Windows application icon");
    }
}
