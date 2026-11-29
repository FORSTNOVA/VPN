use std::sync::Arc;

use futures::{SinkExt, TryStreamExt};
use tokio_util::codec::LengthDelimitedCodec;
use tracing::{debug, warn};

use crate::{
    app::{
        dispatcher::Dispatcher,
        dns::{ThreadSafeDNSResolver, exchange_with_resolver},
        net::DEFAULT_OUTBOUND_INTERFACE,
    },
    session::{Network, Session, Type},
};

pub(crate) async fn handle_inbound_stream(
    stream: watfaq_netstack::TcpStream,

    dispatcher: Arc<Dispatcher>,
    so_mark: Option<u32>,
    dns: Option<ThreadSafeDNSResolver>,
) {
    if stream.remote_addr().port() == 53 && let Some(resolver) = dns {
        if let Err(e) = serve_dns_tcp(stream, &resolver).await {
            warn!("TUN TCP DNS exchange failed: {e}");
        }
        return;
    }
    let sess = Session {
        network: Network::Tcp,
        typ: Type::Tun,
        source: stream.local_addr(),
        destination: stream.remote_addr().into(),
        tun_destination_ip: Some(stream.remote_addr().ip()),
        iface: DEFAULT_OUTBOUND_INTERFACE
            .read()
            .await
            .clone()
            .inspect(|x| {
                debug!(
                    "selecting outbound interface: {:?} for tun TCP connection",
                    x
                );
            }),
        so_mark,
        ..Default::default()
    };

    debug!("new tun TCP session assigned: {}", sess);
    dispatcher.dispatch_stream(sess, Box::new(stream)).await;
}

async fn serve_dns_tcp(
    stream: watfaq_netstack::TcpStream,
    resolver: &ThreadSafeDNSResolver,
) -> anyhow::Result<()> {
    let mut frames = LengthDelimitedCodec::builder()
        .length_field_type::<u16>()
        .max_frame_length(u16::MAX.into())
        .new_framed(stream);
    while let Some(frame) = frames.try_next().await? {
        let query = hickory_proto::op::Message::from_vec(&frame)?;
        let mut response = exchange_with_resolver(resolver, &query, true).await?;
        response.metadata.id = query.metadata.id;
        frames.send(bytes::Bytes::from(response.to_vec()?)).await?;
    }
    Ok(())
}
