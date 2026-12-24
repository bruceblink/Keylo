use anyhow::{ensure, Result};
use hickory_proto::rr::{
    rdata::{CNAME, SOA, TXT},
    LowerName, Name, RData, Record,
};
use hickory_server::{
    server::Server,
    store::in_memory::InMemoryZoneHandler,
    zone_handler::{AxfrPolicy, Catalog, ZoneType},
};
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::UdpSocket, task::JoinHandle};

pub(crate) struct LocalDnsService {
    address: SocketAddr,
    zone: Arc<InMemoryZoneHandler>,
    task: JoinHandle<()>,
}

impl LocalDnsService {
    pub(crate) async fn start() -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let address = socket.local_addr()?;
        Self::start_with_socket(socket, address).await
    }

    pub(crate) async fn start_at(address: SocketAddr) -> Result<Self> {
        let socket = UdpSocket::bind(address).await?;
        Self::start_with_socket(socket, address).await
    }

    async fn start_with_socket(socket: UdpSocket, address: SocketAddr) -> Result<Self> {
        let origin = Name::from_ascii("test.")?;
        let zone = Arc::new(InMemoryZoneHandler::empty(
            origin.clone(),
            ZoneType::Primary,
            AxfrPolicy::Deny,
        ));
        ensure!(
            zone.upsert(soa_record(origin), 1).await,
            "local SOA insert failed"
        );
        let mut catalog = Catalog::new();
        catalog.upsert(
            LowerName::new(&Name::from_ascii("test.")?),
            vec![zone.clone()],
        );
        let mut server = Server::new(catalog);
        server.register_socket(socket);
        let task = tokio::spawn(async move {
            let _ = server.block_until_done().await;
        });
        Ok(Self {
            address,
            zone,
            task,
        })
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) async fn add_txt_segments(&self, owner: &str, segments: &[&[u8]]) -> Result<()> {
        let name = Name::from_ascii(owner)?;
        let txt = TXT::try_new(segments.iter().map(|segment| segment.to_vec()))?;
        ensure!(
            self.zone
                .upsert(Record::from_rdata(name, 30, RData::TXT(txt)), 2)
                .await,
            "local TXT insert failed"
        );
        Ok(())
    }

    pub(crate) async fn add_cname(&self, owner: &str, target: &str) -> Result<()> {
        let owner = Name::from_ascii(owner)?;
        let target = Name::from_ascii(target)?;
        ensure!(
            self.zone
                .upsert(
                    Record::from_rdata(owner, 30, RData::CNAME(CNAME(target))),
                    3
                )
                .await,
            "local CNAME insert failed"
        );
        Ok(())
    }
}

impl Drop for LocalDnsService {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(crate) struct SilentDnsService {
    _socket: UdpSocket,
    address: SocketAddr,
}

impl SilentDnsService {
    pub(crate) async fn start() -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let address = socket.local_addr()?;
        Ok(Self {
            _socket: socket,
            address,
        })
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }
}

fn soa_record(origin: Name) -> Record {
    let hostmaster = Name::from_ascii("hostmaster.test.").expect("valid local test DNS name");
    Record::from_rdata(
        origin.clone(),
        30,
        RData::SOA(SOA::new(origin, hostmaster, 1, 30, 30, 30, 30)),
    )
}
