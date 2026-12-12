//! `scout`: Scout's window on its own, asking the apps' command lines.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    scout::run()
}
