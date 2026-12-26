//! The ESKM plugin in a process of its own: `docs/plugin-eskm.md`.

fn main() -> std::process::ExitCode {
    kmipkit_plugin_process::run(kmipkit_plugin_eskm::EskmPlugin)
}
