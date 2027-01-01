use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use zerokeys::commands::{self, Events};
use zerokeys::config::{self, Home};

/// Run AI coding agents in Virtax microVMs that hold no secrets.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Where 0keys keeps its files [default: ~/.zerokeys]
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Let sandboxes use an API: any that takes its key in a header
    Add {
        /// The API, such as https://api.example.com/v1. What is below this path is allowed
        url: String,
        /// The name of the variable that holds your key, and never the key itself
        #[arg(value_name = "KEY_VARIABLE")]
        variable: String,
        /// What the policy calls it [default: the host]
        #[arg(long)]
        name: Option<String>,
        /// The header the key goes in
        #[arg(long, default_value = "Authorization")]
        header: String,
        /// What goes before the key [default: "Bearer " for Authorization, and nothing for others]
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long, value_delimiter = ',', default_value = "GET,POST")]
        methods: Vec<String>,
        #[arg(long, default_value = "policy.yaml")]
        policy: PathBuf,
    },
    /// Make the CA, the locked-down network and the warm template, and write the proxy's host service
    Init {
        /// The OCI image sandboxes are made from. It needs `sh`
        #[arg(long)]
        image: String,
        /// The policy the proxy starts with. Its credentials are read from this environment
        #[arg(long, default_value = "policy.yaml")]
        policy: PathBuf,
        /// The address machines reach the proxy at
        #[arg(long, default_value = config::SERVICE_ADDRESS)]
        service_address: Ipv4Addr,
        #[arg(long, default_value_t = config::PROXY_PORT, value_parser = clap::value_parser!(u16).range(1..65535))]
        proxy_port: u16,
        /// The OCI image of the proxy itself
        #[arg(long, default_value = config::PROXY_IMAGE)]
        proxy_image: String,
        /// The control API as the worker reaches it [default: VIRTAX_API]
        #[arg(long)]
        service_api: Option<String>,
        #[arg(long, default_value_t = 2)]
        cpus: u32,
        /// Each sandbox's memory, in GiB
        #[arg(long, default_value_t = 4)]
        memory: u32,
    },
    /// Serve the proxy. A Virtax worker starts this as a host service
    Proxy {
        #[arg(long)]
        policy: Option<PathBuf>,
        /// The address to listen on, with or without a port. The admin API has the port after it
        #[arg(long)]
        listen: String,
        /// The worker's socket, which a worker gives its host services
        #[arg(long)]
        worker: Option<PathBuf>,
        /// The service's configuration, which a worker gives its host services
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Run a command in a fresh sandbox, and stream what the policy decides
    Run {
        #[arg(long, default_value = "policy.yaml")]
        policy: PathBuf,
        #[arg(long)]
        name: String,
        /// Give the command a terminal, for an agent with a screen of its own
        #[arg(long, short = 't')]
        tty: bool,
        /// Where the live events go [default: stdout, or off with --tty]
        #[arg(long)]
        events: Option<Events>,
        /// Keep the sandbox when the command ends
        #[arg(long)]
        keep: bool,
        /// A variable for the command. A real credential is refused
        #[arg(long, value_name = "NAME=VALUE", value_parser = variable)]
        env: Vec<(String, String)>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        workdir: Option<String>,
        /// The proxy's admin API [default: the service address, the port after the proxy's]
        #[arg(long, value_name = "URL")]
        admin: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Show the audit log
    Audit {
        #[arg(long)]
        machine: Option<String>,
        #[arg(long, short)]
        follow: bool,
        /// Print the events as JSON lines
        #[arg(long)]
        json: bool,
        /// Read this log in place of asking the proxy
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, value_name = "URL")]
        admin: Option<String>,
    },
    /// Show why a forensic point was taken, and how to look inside it
    Inspect {
        point: String,
        #[arg(long, value_name = "URL")]
        admin: Option<String>,
    },
}

fn variable(given: &str) -> Result<(String, String), String> {
    match given.split_once('=') {
        Some((name, value)) if !name.is_empty() => Ok((name.to_owned(), value.to_owned())),
        _ => Err("give it as NAME=VALUE".to_owned()),
    }
}

async fn run(cli: Cli) -> anyhow::Result<i32> {
    let home = Home::open(cli.home)?;
    match cli.command {
        Command::Add { url, variable, name, header, prefix, methods, policy } => {
            commands::add(&commands::Add { url, variable, name, header, prefix, methods, policy })?;
        }
        Command::Init {
            image,
            policy,
            service_address,
            proxy_port,
            proxy_image,
            service_api,
            cpus,
            memory,
        } => {
            let asked = commands::Init {
                image,
                policy,
                service_address,
                proxy_port,
                proxy_image,
                service_api,
                cpus,
                memory_gib: memory,
            };
            commands::init(&home, asked).await?;
        }
        Command::Proxy { policy, listen, worker, config } => {
            commands::proxy(&home, commands::Serve { policy, listen, worker, config }).await?;
        }
        Command::Run { policy, name, tty, events, keep, env, user, workdir, admin, command } => {
            let asked = commands::Run {
                policy,
                name,
                command,
                admin,
                events,
                terminal: tty,
                keep,
                env,
                user,
                workdir,
            };
            return commands::run(&home, asked).await;
        }
        Command::Audit { machine, follow, json, file, admin } => {
            commands::audit(&home, commands::Audit { machine, follow, json, admin, file }).await?;
        }
        Command::Inspect { point, admin } => commands::inspect(&home, &point, admin).await?,
    }
    Ok(0)
}

fn main() -> ExitCode {
    let filter = EnvFilter::try_from_env("ZEROKEYS_LOG").unwrap_or_else(|_| EnvFilter::new("zerokeys=info"));
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("zerokeys: {error}");
            return ExitCode::FAILURE;
        }
    };
    let code = match runtime.block_on(run(cli)) {
        Ok(code) => u8::try_from(code).unwrap_or(1),
        Err(error) => {
            eprintln!("zerokeys: {error:#}");
            1
        }
    };
    // A read of the terminal may still be under way, and is not waited for.
    runtime.shutdown_background();
    ExitCode::from(code)
}
