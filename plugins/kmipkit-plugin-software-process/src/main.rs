//! The software plugin in a process of its own, for whoever wants the master
//! key out of the process of the server: `docs/plugin-software.md`.

fn main() -> std::process::ExitCode {
    kmipkit_plugin_process::run(kmipkit_plugin_software::SoftwarePlugin)
}
