//! The PKCS#11 plugin in a process of its own: `docs/plugin-pkcs11.md`.

fn main() -> std::process::ExitCode {
    kmipkit_plugin_process::run(kmipkit_plugin_pkcs11::Pkcs11Plugin::default())
}
