//! The fake ESKM of the tests, to try the plugin with no appliance
//! (`docs/plugin-eskm.md`). It writes its files in the folder it is given,
//! says the settings of the plugin on the standard output, and serves until
//! it is stopped. **It protects nothing.**

#[path = "../tests/fake/mod.rs"]
mod fake;

fn main() {
    let folder = std::env::args_os().nth(1).expect("the folder of its files");
    let folder = std::path::absolute(folder).expect("a folder");
    let fake = fake::Fake::start_in(&folder);
    println!("{}", fake.settings());
    loop {
        std::thread::park();
    }
}
