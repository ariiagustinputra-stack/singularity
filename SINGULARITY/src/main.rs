use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match singularity::cli::run_from_env().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
