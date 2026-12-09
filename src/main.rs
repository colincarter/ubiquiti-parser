#![forbid(unsafe_code)]

use std::process::ExitCode;

use ubiquiti_parser::parse;
use ubiquiti_parser::sample::SAMPLE_PACKET;

fn main() -> ExitCode {
    match parse(&SAMPLE_PACKET) {
        Ok(packet) => {
            for address in &packet.addresses {
                println!("{address}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Failed to parse: {err}");
            ExitCode::FAILURE
        }
    }
}
