use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match singularity::cli::run_with_exit().await {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
