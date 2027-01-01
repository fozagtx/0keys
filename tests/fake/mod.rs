//! A cluster at the wire, on loopback addresses of its own: as much of the
//! control API and of a worker's socket as 0keys calls, kept by Virtax's own
//! generated types. A command "in a machine" is a process here whose curl calls
//! from the machine's address. What it cannot show is Virtax's isolation: that
//! nothing else is let out is for `scripts/demo.sh`, on a real cluster.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream, UnixListenerStream};
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status};
use virtax_cluster_proto as cluster;
use virtax_cluster_proto::hosted_server::{Hosted, HostedServer};
use virtax_control_api::{
    cluster as c, disk as d, fs, inside as i, machine as m, network as n, point as p, secret as s,
};
use virtax_machine::proto as model;

static NEXT: AtomicU8 = AtomicU8::new(1);

pub struct World {
    /// The first three numbers of every address here.
    block: [u8; 3],
    dir: PathBuf,
    ids: AtomicU64,
    at: AtomicU64,
    /// What was asked that changes something, in order.
    calls: Mutex<Vec<String>>,
    machines: Mutex<BTreeMap<String, cluster::Placed>>,
    points: Mutex<BTreeMap<String, model::Point>>,
    networks: Mutex<BTreeMap<String, model::Network>>,
    stores: Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
    disks: Mutex<BTreeMap<String, model::Disk>>,
    /// The processes of each machine.
    processes: Mutex<HashMap<String, Vec<u32>>>,
    events: broadcast::Sender<c::Event>,
    log: Mutex<Vec<c::Event>>,
    pub refuse_pauses: Mutex<bool>,
}

#[derive(Clone)]
pub struct Fake(pub Arc<World>);

impl Fake {
    pub async fn start(dir: &Path) -> Fake {
        let block = [127, 64 + (std::process::id() % 128) as u8, NEXT.fetch_add(1, Ordering::SeqCst)];
        let fake = Fake(Arc::new(World {
            block,
            dir: dir.to_owned(),
            ids: AtomicU64::new(1),
            at: AtomicU64::new(1),
            calls: Mutex::default(),
            machines: Mutex::default(),
            points: Mutex::default(),
            networks: Mutex::default(),
            stores: Mutex::default(),
            disks: Mutex::default(),
            processes: Mutex::default(),
            events: broadcast::channel(256).0,
            log: Mutex::default(),
            refuse_pauses: Mutex::new(false),
        }));
        let listener = TcpListener::bind(SocketAddr::from((fake.address(1), 7400))).await.unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(c::cluster_server::ClusterServer::new(fake.clone()))
                .add_service(m::machine_server::MachineServer::new(fake.clone()))
                .add_service(d::disk_server::DiskServer::new(fake.clone()))
                .add_service(n::network_server::NetworkServer::new(fake.clone()))
                .add_service(p::point_server::PointServer::new(fake.clone()))
                .add_service(i::inside_server::InsideServer::new(fake.clone()))
                .add_service(fs::fs_server::FsServer::new(fake.clone()))
                .add_service(s::secret_server::SecretServer::new(fake.clone()))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let worker = UnixListener::bind(fake.worker()).unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(HostedServer::new(fake.clone()))
                .serve_with_incoming(UnixListenerStream::new(worker)),
        );
        fake
    }

    pub fn address(&self, last: u8) -> Ipv4Addr {
        let [a, b, c] = self.0.block;
        Ipv4Addr::new(a, b, c, last)
    }

    pub fn worker(&self) -> PathBuf {
        self.0.dir.join("worker.sock")
    }

    pub fn calls(&self) -> Vec<String> {
        self.0.calls.lock().unwrap().clone()
    }

    pub fn machines(&self) -> Vec<cluster::Placed> {
        self.0.machines.lock().unwrap().values().cloned().collect()
    }

    pub fn points(&self) -> Vec<model::Point> {
        self.0.points.lock().unwrap().values().cloned().collect()
    }

    pub fn networks(&self) -> usize {
        self.0.networks.lock().unwrap().len()
    }

    /// A secret as the cluster gives it to a host service.
    pub fn secret(&self, store: &str, name: &str) -> String {
        String::from_utf8(self.0.stores.lock().unwrap()[store][name].clone()).unwrap()
    }

    /// Everything the cluster was given but secrets, as text to search.
    pub fn everything(&self) -> String {
        format!("{:?}{:?}{:?}", self.calls(), self.machines(), self.points())
    }

    fn call(&self, what: impl Into<String>) {
        self.0.calls.lock().unwrap().push(what.into());
    }

    fn id(&self, kind: &str) -> String {
        format!("{kind}_{}", self.0.ids.fetch_add(1, Ordering::SeqCst))
    }

    fn tell(&self, what: c::event::What) {
        let at = self.0.at.fetch_add(1, Ordering::SeqCst);
        let event = c::Event { at, time: None, what: Some(what) };
        let mut log = self.0.log.lock().unwrap();
        log.push(event.clone());
        let _ = self.0.events.send(event);
    }

    fn machine(&self, id: &str) -> Result<cluster::Placed, Status> {
        self.0.machines.lock().unwrap().get(id).cloned().ok_or_else(|| Status::not_found("no such machine"))
    }

    fn signal(&self, machine: &str, signal: &str) {
        for group in self.0.processes.lock().unwrap().get(machine).into_iter().flatten() {
            let _ = std::process::Command::new("kill")
                .args([signal, "--", &format!("-{group}")])
                .stderr(Stdio::null())
                .status();
        }
    }

    /// Has the machine want to be in a phase, and get there a little later.
    fn want(&self, id: &str, to: model::Phase) -> Result<Response<cluster::Wanted>, Status> {
        let from = {
            let mut machines = self.0.machines.lock().unwrap();
            let machine = machines.get_mut(id).ok_or_else(|| Status::not_found("no such machine"))?;
            machine.wanted = to.into();
            machine.phase()
        };
        let (fake, id) = (self.clone(), id.to_owned());
        let wanted = cluster::Wanted { machine: id.clone(), wanted: to.into(), gently: None };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            match to {
                model::Phase::Paused => fake.signal(&id, "-STOP"),
                model::Phase::Stopped => fake.signal(&id, "-KILL"),
                _ => {}
            }
            if let Some(machine) = fake.0.machines.lock().unwrap().get_mut(&id) {
                machine.phase = to.into();
                machine.on = (to != model::Phase::Stopped).then(|| "worker-1".to_owned());
            }
            fake.tell(c::event::What::MachinePhase(c::MachinePhase {
                machine: id,
                from: from.into(),
                to: to.into(),
            }));
        });
        Ok(Response::new(wanted))
    }

    fn disk(&self, described: Option<model::Described>) -> model::Disk {
        let disk = model::Disk {
            id: self.id("dsk"),
            size: 1 << 30,
            ready: true,
            name: described.and_then(|described| described.name).unwrap_or_default(),
            ..Default::default()
        };
        self.0.disks.lock().unwrap().insert(disk.id.clone(), disk.clone());
        disk
    }
}

fn labels(described: &Option<model::Described>) -> HashMap<String, String> {
    described
        .as_ref()
        .and_then(|d| d.labels.clone())
        .map(|labels| labels.labels.into_iter().collect())
        .unwrap_or_default()
}

fn name(described: &Option<model::Described>) -> String {
    described.as_ref().and_then(|described| described.name.clone()).unwrap_or_default()
}

pub fn net(placed: &cluster::Placed) -> model::NetDevice {
    placed
        .shape
        .as_ref()
        .unwrap()
        .devices
        .iter()
        .find_map(|device| match &device.kind {
            Some(model::device::Kind::Net(net)) => Some(net.clone()),
            _ => None,
        })
        .unwrap()
}

/// The variables a machine has of its own.
pub fn environment(inside: &Option<model::Inside>) -> BTreeMap<String, String> {
    let env = inside.as_ref().and_then(|inside| inside.environment.clone()).unwrap_or_default().env;
    env.into_iter()
        .filter_map(|(name, value)| match value.env_value {
            Some(model::env_value::EnvValue::Value(value)) => Some((name, value)),
            _ => None,
        })
        .collect()
}

#[tonic::async_trait]
impl c::cluster_server::Cluster for Fake {
    async fn leadership(
        &self,
        _: Request<c::LeadershipRequest>,
    ) -> Result<Response<BoxStream<c::LeadershipAnswer>>, Status> {
        let answer = c::LeadershipAnswer {
            leader: Some(cluster::Control {
                name: "ctl-0".to_owned(),
                at: self.address(1).to_string(),
                ..Default::default()
            }),
        };
        Ok(Response::new(Box::pin(tokio_stream::iter([Ok(answer)]).chain(tokio_stream::pending()))))
    }

    async fn events(
        &self,
        request: Request<c::EventsRequest>,
    ) -> Result<Response<BoxStream<c::Event>>, Status> {
        let request = request.into_inner();
        let (kept, mut live) = {
            let log = self.0.log.lock().unwrap();
            let kept: Vec<_> = match request.after {
                Some(after) => log.iter().filter(|event| event.at > after).cloned().collect(),
                None => Vec::new(),
            };
            (kept, self.0.events.subscribe())
        };
        let (send, sent) = mpsc::channel(64);
        tokio::spawn(async move {
            for event in kept {
                let _ = send.send(Ok(event)).await;
            }
            while let Ok(event) = live.recv().await {
                if send.send(Ok(event)).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(sent))))
    }
}

#[tonic::async_trait]
impl m::machine_server::Machine for Fake {
    async fn create(&self, request: Request<m::CreateRequest>) -> Result<Response<cluster::Placed>, Status> {
        let request = request.into_inner();
        let id = self.id("mch");
        let mut devices = request.devices;
        for device in &mut devices {
            if let Some(model::device::Kind::Net(net)) = &mut device.kind {
                let last = self.0.ids.fetch_add(1, Ordering::SeqCst) as u8;
                net.address = Some(self.address(last).to_string());
            }
        }
        let (disk, inside, from) = match request.start.and_then(|start| start.from) {
            Some(model::start::From::Oci(oci)) => (oci.disk, oci.inside, None),
            Some(model::start::From::Point(point)) => {
                let points = self.0.points.lock().unwrap();
                let of = points.get(&point.point).ok_or_else(|| Status::not_found("no such point"))?;
                (point.disk, of.inside.clone(), Some(point.point))
            }
            _ => return Err(Status::invalid_argument("not built here")),
        };
        devices.push(model::Device {
            kind: Some(model::device::Kind::Block(model::BlockDevice {
                name: "boot".to_owned(),
                disk,
                mount_at: None,
            })),
        });
        let placed = cluster::Placed {
            id: id.clone(),
            name: name(&request.described),
            labels: labels(&request.described),
            shape: Some(model::Shape {
                cpus: 2,
                memory: 1 << 30,
                kind: model::Kind::Oci.into(),
                devices,
                ..Default::default()
            }),
            inside,
            phase: model::Phase::Stopped.into(),
            wanted: model::Phase::Running.into(),
            from,
            ..Default::default()
        };
        self.call(format!("create {id} {}", placed.name));
        self.0.machines.lock().unwrap().insert(id.clone(), placed.clone());
        self.want(&id, model::Phase::Running)?;
        Ok(Response::new(placed))
    }

    async fn get(&self, request: Request<m::GetRequest>) -> Result<Response<cluster::Placed>, Status> {
        self.machine(&request.into_inner().machine).map(Response::new)
    }

    async fn list(&self, _: Request<m::ListRequest>) -> Result<Response<m::ListAnswer>, Status> {
        Ok(Response::new(m::ListAnswer { machines: self.machines() }))
    }

    async fn stop(&self, request: Request<m::StopRequest>) -> Result<Response<cluster::Wanted>, Status> {
        let id = request.into_inner().machine;
        self.call(format!("stop {id}"));
        self.want(&id, model::Phase::Stopped)
    }

    async fn pause(&self, request: Request<m::PauseRequest>) -> Result<Response<cluster::Wanted>, Status> {
        let id = request.into_inner().machine;
        if *self.0.refuse_pauses.lock().unwrap() {
            return Err(Status::failed_precondition("no pause today"));
        }
        self.call(format!("pause {id}"));
        self.want(&id, model::Phase::Paused)
    }

    async fn capture(&self, request: Request<m::CaptureRequest>) -> Result<Response<model::Point>, Status> {
        let request = request.into_inner();
        let machine = self.machine(&request.machine)?;
        self.call(format!("capture {} {:?}", machine.id, machine.phase()));
        let point = model::Point {
            id: self.id("pnt"),
            of: machine.id,
            shape: machine.shape,
            inside: machine.inside,
            name: name(&request.described),
            labels: labels(&request.described),
            disks: vec![model::PointDisk { name: "boot".to_owned(), disk: self.disk(None).id }],
            ready: true,
            ..Default::default()
        };
        self.0.points.lock().unwrap().insert(point.id.clone(), point.clone());
        Ok(Response::new(point))
    }

    async fn remove(&self, request: Request<m::RemoveRequest>) -> Result<Response<m::RemoveAnswer>, Status> {
        let id = request.into_inner().machine;
        let machine = self.machine(&id)?;
        if machine.phase() != model::Phase::Stopped {
            return Err(Status::failed_precondition("it is not stopped"));
        }
        self.call(format!("remove {id}"));
        self.0.machines.lock().unwrap().remove(&id);
        let left = machine.shape.unwrap().devices.into_iter().filter_map(|device| match device.kind {
            Some(model::device::Kind::Block(block)) => Some(block.disk),
            _ => None,
        });
        Ok(Response::new(m::RemoveAnswer { removed: id, left: left.collect() }))
    }
}

#[tonic::async_trait]
impl d::disk_server::Disk for Fake {
    async fn from_image(
        &self,
        request: Request<d::FromImageRequest>,
    ) -> Result<Response<model::Disk>, Status> {
        Ok(Response::new(self.disk(request.into_inner().described)))
    }

    async fn copy(&self, request: Request<d::CopyRequest>) -> Result<Response<model::Disk>, Status> {
        Ok(Response::new(self.disk(request.into_inner().described)))
    }

    async fn get(&self, request: Request<d::GetRequest>) -> Result<Response<model::Disk>, Status> {
        let disks = self.0.disks.lock().unwrap();
        disks
            .get(&request.into_inner().disk)
            .cloned()
            .map(Response::new)
            .ok_or_else(|| Status::not_found("no such disk"))
    }

    async fn ready(&self, request: Request<d::ReadyRequest>) -> Result<Response<model::Disk>, Status> {
        let id = request.into_inner().disk;
        self.get(Request::new(d::GetRequest { disk: id })).await
    }

    async fn remove(&self, request: Request<d::RemoveRequest>) -> Result<Response<d::RemoveAnswer>, Status> {
        let removed = request.into_inner().disk;
        self.0.disks.lock().unwrap().remove(&removed);
        Ok(Response::new(d::RemoveAnswer { removed }))
    }
}

#[tonic::async_trait]
impl n::network_server::Network for Fake {
    async fn create(&self, request: Request<n::CreateRequest>) -> Result<Response<model::Network>, Status> {
        let network = model::Network {
            id: self.id("net"),
            name: name(&request.into_inner().described),
            ..Default::default()
        };
        self.0.networks.lock().unwrap().insert(network.id.clone(), network.clone());
        Ok(Response::new(network))
    }

    async fn remove(&self, request: Request<n::RemoveRequest>) -> Result<Response<n::RemoveAnswer>, Status> {
        let removed = request.into_inner().network;
        self.0.networks.lock().unwrap().remove(&removed);
        Ok(Response::new(n::RemoveAnswer { removed }))
    }
}

#[tonic::async_trait]
impl p::point_server::Point for Fake {
    async fn get(&self, request: Request<p::GetRequest>) -> Result<Response<model::Point>, Status> {
        let points = self.0.points.lock().unwrap();
        points
            .get(&request.into_inner().point)
            .cloned()
            .map(Response::new)
            .ok_or_else(|| Status::not_found("no such point"))
    }

    async fn ready(&self, request: Request<p::ReadyRequest>) -> Result<Response<model::Point>, Status> {
        let point = request.into_inner().point;
        self.get(Request::new(p::GetRequest { point })).await
    }
}

impl Fake {
    fn store(&self, id: &str) -> Result<Response<model::SecretStore>, Status> {
        let stores = self.0.stores.lock().unwrap();
        let store = stores.get(id).ok_or_else(|| Status::not_found("no such store"))?;
        Ok(Response::new(model::SecretStore {
            id: id.to_owned(),
            secrets: store.keys().cloned().collect(),
            ..Default::default()
        }))
    }
}

#[tonic::async_trait]
impl s::secret_server::Secret for Fake {
    async fn create_store(
        &self,
        request: Request<s::CreateStoreRequest>,
    ) -> Result<Response<model::SecretStore>, Status> {
        let id = self.id("sto");
        let secrets = request.into_inner().secrets.into_iter().collect();
        self.0.stores.lock().unwrap().insert(id.clone(), secrets);
        self.store(&id)
    }

    async fn get_store(
        &self,
        request: Request<s::GetStoreRequest>,
    ) -> Result<Response<model::SecretStore>, Status> {
        self.store(&request.into_inner().store)
    }

    async fn set(&self, request: Request<s::SetRequest>) -> Result<Response<model::SecretStore>, Status> {
        let request = request.into_inner();
        let secret = request.secret.unwrap();
        self.0.stores.lock().unwrap().get_mut(&secret.store).unwrap().insert(secret.name, request.value);
        self.store(&secret.store)
    }
}

#[tonic::async_trait]
impl fs::fs_server::Fs for Fake {
    async fn write(
        &self,
        request: Request<tonic::Streaming<fs::WriteRequest>>,
    ) -> Result<Response<fs::Entry>, Status> {
        let mut incoming = request.into_inner();
        let (mut path, mut held) = (Vec::new(), Vec::new());
        while let Some(message) = incoming.message().await? {
            match message.request {
                Some(fs::write_request::Request::Start(start)) => path = start.path,
                Some(fs::write_request::Request::Chunk(chunk)) => held.extend(chunk.bytes),
                None => {}
            }
        }
        let file = String::from_utf8(path.clone()).unwrap().replace('/', "_");
        std::fs::write(self.0.dir.join(file), held).unwrap();
        Ok(Response::new(fs::Entry { name: path.clone(), path, ..Default::default() }))
    }
}

#[tonic::async_trait]
impl i::inside_server::Inside for Fake {
    async fn exec(
        &self,
        request: Request<tonic::Streaming<i::ExecRequest>>,
    ) -> Result<Response<BoxStream<i::Written>>, Status> {
        let mut incoming = request.into_inner();
        let Some(i::exec_request::Request::Start(start)) =
            incoming.message().await?.and_then(|message| message.request)
        else {
            return Err(Status::invalid_argument("a start is first"));
        };
        let machine = self.machine(&start.machine)?;
        let exec = start.exec.unwrap_or_default();
        self.call(format!("exec {} {:?} {:?}", machine.id, exec.command, exec.env));
        let (send, written) = mpsc::channel(64);
        let say = |written| Ok(i::Written { written: Some(written) });
        let exited =
            |code| i::written::Written::Exited(i::Exited { exited: Some(i::exited::Exited::Code(code)) });
        if machine.from.is_none() {
            // What prepares the template would change this very system: it is not run.
            send.send(say(exited(0))).await.unwrap();
            return Ok(Response::new(Box::pin(ReceiverStream::new(written))));
        }

        let home = self.0.dir.join(&machine.id);
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join(".curlrc"), format!("interface = {}\n", net(&machine).address.unwrap()))
            .unwrap();
        let mut command = tokio::process::Command::new(&exec.command[0]);
        command
            .args(&exec.command[1..])
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .envs(environment(&machine.inside))
            .envs(exec.env)
            .env("CURL_HOME", &home)
            .env("CURL_CA_BUNDLE", self.0.dir.join("_usr_local_share_ca-certificates_zerokeys-ca.crt"))
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|error| Status::internal(error.to_string()))?;
        self.0.processes.lock().unwrap().entry(machine.id).or_default().push(child.id().unwrap());
        let mut output = child.stdout.take().unwrap();
        let mut errors = child.stderr.take().unwrap();
        tokio::spawn(async move {
            let (mut out, mut err) = (vec![0; 4096], vec![0; 4096]);
            let (mut out_open, mut err_open) = (true, true);
            while out_open || err_open {
                let piece = tokio::select! {
                    read = output.read(&mut out), if out_open => match read.unwrap_or(0) {
                        0 => { out_open = false; continue }
                        read => i::written::Written::Output(out[..read].to_vec()),
                    },
                    read = errors.read(&mut err), if err_open => match read.unwrap_or(0) {
                        0 => { err_open = false; continue }
                        read => i::written::Written::Errors(err[..read].to_vec()),
                    },
                };
                let _ = send.send(Ok(i::Written { written: Some(piece) })).await;
            }
            let code = child.wait().await.unwrap().code().unwrap_or(137);
            let _ = send.send(Ok(i::Written { written: Some(exited(code)) })).await;
            while let Ok(Some(_)) = incoming.message().await {}
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(written))))
    }
}

#[tonic::async_trait]
impl Hosted for Fake {
    async fn who_is(
        &self,
        request: Request<cluster::WhoIsRequest>,
    ) -> Result<Response<cluster::Placed>, Status> {
        let address = request.into_inner().address;
        self.machines()
            .into_iter()
            .find(|machine| net(machine).address.as_deref() == Some(&address))
            .map(Response::new)
            .ok_or_else(|| Status::not_found("no such caller"))
    }

    async fn call(
        &self,
        _: Request<tonic::Streaming<cluster::HostedCallRequest>>,
    ) -> Result<Response<BoxStream<cluster::HostedChunk>>, Status> {
        Err(Status::unimplemented("not built here"))
    }
}
