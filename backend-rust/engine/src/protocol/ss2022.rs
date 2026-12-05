//! SIP022 client headers and UDP sessions, with SIP023 AES identity headers.
use super::{AeadCipher, ShadowsocksCipher, TargetAddr, TAG_LEN};
use aes::cipher::{Block, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use chacha20poly1305::{aead::AeadInPlace, XChaCha20Poly1305, XNonce};
use marmo_proto::shadowsocks::{validate_timestamp, Window};
use rand::{Rng, RngCore};
use std::{
    collections::HashMap,
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

fn subkey(context: &str, key: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(key);
    hasher.update(salt);
    *hasher.finalize().as_bytes()
}

fn session_cipher(kind: ShadowsocksCipher, key: &[u8], salt: &[u8]) -> AeadCipher {
    let derived = subkey("shadowsocks 2022 session subkey", key, salt);
    AeadCipher::new(kind, &derived[..kind.key_len()])
}

fn encrypt_block(key: &[u8], block: &mut Block<Aes128>) {
    match key.len() {
        16 => Aes128::new_from_slice(key).unwrap().encrypt_block(block),
        32 => Aes256::new_from_slice(key).unwrap().encrypt_block(block),
        _ => unreachable!("validated AES PSK length"),
    }
}

pub(super) struct Keys {
    chain: Vec<Vec<u8>>,
}

impl Keys {
    pub(super) fn parse(kind: ShadowsocksCipher, password: &str) -> io::Result<Self> {
        let mut chain = Vec::new();
        for (index, segment) in password.split(':').enumerate() {
            let decoder = if segment.ends_with('=') {
                STANDARD
            } else {
                STANDARD_NO_PAD
            };
            let key = decoder.decode(segment).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid Shadowsocks 2022 PSK {} base64: {e}", index + 1),
                )
            })?;
            if key.len() != kind.key_len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Shadowsocks 2022 PSK {} must be {} bytes",
                        index + 1,
                        kind.key_len()
                    ),
                ));
            }
            chain.push(key);
        }
        if kind == ShadowsocksCipher::ChaCha20Poly1305 && chain.len() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Shadowsocks 2022 ChaCha20 does not support EIH",
            ));
        }
        Ok(Self { chain })
    }

    pub(super) fn user(&self) -> &[u8] {
        self.chain.last().expect("validated nonempty PSK chain")
    }

    pub(super) fn request(
        &self,
        kind: ShadowsocksCipher,
        target: &TargetAddr,
        salt: &[u8],
        out: &mut Vec<u8>,
    ) -> io::Result<AeadCipher> {
        for pair in self.chain.windows(2) {
            let key = subkey("shadowsocks 2022 identity subkey", &pair[0], salt);
            let mut id =
                Block::<Aes128>::clone_from_slice(&blake3::hash(&pair[1]).as_bytes()[..16]);
            encrypt_block(&key[..kind.key_len()], &mut id);
            out.extend_from_slice(&id);
        }
        let mut variable = Vec::new();
        target.write_socks_addr(&mut variable)?;
        let mut rng = rand::thread_rng();
        let padding = rng.gen_range(1u16..=900);
        variable.extend_from_slice(&padding.to_be_bytes());
        let pos = variable.len();
        variable.resize(pos + usize::from(padding), 0);
        rng.fill_bytes(&mut variable[pos..]);

        let mut cipher = session_cipher(kind, self.user(), salt);
        let mut fixed = [0; 11];
        fixed[1..9].copy_from_slice(&now()?.to_be_bytes());
        fixed[9..].copy_from_slice(&(variable.len() as u16).to_be_bytes());
        let tag = cipher.encrypt_in_place_slice(&mut fixed)?;
        out.extend_from_slice(&fixed);
        out.extend_from_slice(&tag);
        cipher.encrypt_in_place(&mut variable)?;
        out.extend_from_slice(&variable);
        Ok(cipher)
    }
}

fn check_server_header(body: &[u8]) -> io::Result<()> {
    if body[0] != 1 {
        return Err(invalid("unexpected Shadowsocks 2022 response type"));
    }
    if !validate_timestamp(u64::from_be_bytes(body[1..9].try_into().unwrap()), now()?) {
        return Err(invalid(
            "Shadowsocks 2022 response timestamp outside 30s window",
        ));
    }
    Ok(())
}

pub(super) fn response(
    kind: ShadowsocksCipher,
    key: &[u8],
    request_salt: &[u8],
    header: &mut [u8],
) -> io::Result<(AeadCipher, usize)> {
    let (salt, fixed) = header.split_at_mut(kind.key_len());
    let mut cipher = session_cipher(kind, key, salt);
    let (body, tag) = fixed.split_at_mut(fixed.len() - TAG_LEN);
    cipher.decrypt_in_place_slice(body, tag)?;
    check_server_header(body)?;
    let (prefix, len) = body.split_at(body.len() - 2);
    if &prefix[9..] != request_salt {
        return Err(invalid("Shadowsocks 2022 response request salt mismatch"));
    }
    let len = u16::from_be_bytes(len.try_into().unwrap());
    if len == 0 {
        return Err(invalid("empty Shadowsocks 2022 first response chunk"));
    }
    Ok((cipher, usize::from(len)))
}

pub(super) struct UdpSession {
    keys: Arc<Keys>,
    client_id: [u8; 8],
    next_id: AtomicU64,
    servers: Mutex<HashMap<[u8; 8], (Instant, Window)>>,
}

impl UdpSession {
    pub(super) fn new(keys: Arc<Keys>) -> Self {
        Self {
            keys,
            client_id: rand::random(),
            next_id: AtomicU64::new(0),
            servers: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn encode(
        &self,
        kind: ShadowsocksCipher,
        target: &TargetAddr,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        let id = self
            .next_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| io::Error::other("Shadowsocks 2022 UDP packet ID exhausted"))?;
        let mut header = [0; 16];
        header[..8].copy_from_slice(&self.client_id);
        header[8..].copy_from_slice(&id.to_be_bytes());
        let mut body = Vec::with_capacity(64 + payload.len());
        if kind == ShadowsocksCipher::ChaCha20Poly1305 {
            body.extend_from_slice(&header);
        }
        body.push(0);
        body.extend_from_slice(&now()?.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        target.write_socks_addr(&mut body)?;
        body.extend_from_slice(payload);

        if kind == ShadowsocksCipher::ChaCha20Poly1305 {
            let nonce: [u8; 24] = rand::random();
            XChaCha20Poly1305::new_from_slice(self.keys.user())
                .unwrap()
                .encrypt_in_place((&nonce).into(), b"", &mut body)
                .map_err(|_| invalid("Shadowsocks 2022 UDP encryption failed"))?;
            return Ok([nonce.as_slice(), &body].concat());
        }
        let mut packet = Vec::with_capacity(16 * self.keys.chain.len() + body.len() + TAG_LEN);
        let mut encrypted = header.into();
        encrypt_block(&self.keys.chain[0], &mut encrypted);
        packet.extend_from_slice(&encrypted);
        for pair in self.keys.chain.windows(2) {
            let mut id =
                Block::<Aes128>::clone_from_slice(&blake3::hash(&pair[1]).as_bytes()[..16]);
            for (b, h) in id.iter_mut().zip(header) {
                *b ^= h;
            }
            encrypt_block(&pair[0], &mut id);
            packet.extend_from_slice(&id);
        }
        let mut cipher = session_cipher(kind, self.keys.user(), &self.client_id);
        cipher.nonce.copy_from_slice(&header[4..]);
        cipher.encrypt_in_place(&mut body)?;
        packet.extend_from_slice(&body);
        Ok(packet)
    }

    pub(super) async fn decode(
        &self,
        kind: ShadowsocksCipher,
        packet: &mut [u8],
        out: &mut [u8],
    ) -> io::Result<(usize, TargetAddr)> {
        let key = self.keys.user();
        let (header, body) = if kind == ShadowsocksCipher::ChaCha20Poly1305 {
            let (nonce, rest) = packet
                .split_at_mut_checked(24)
                .ok_or_else(|| invalid("truncated XChaCha20 nonce"))?;
            if rest.len() < 16 + TAG_LEN {
                return Err(invalid("truncated Shadowsocks 2022 UDP packet"));
            }
            let (plain, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
            XChaCha20Poly1305::new_from_slice(key)
                .unwrap()
                .decrypt_in_place_detached(XNonce::from_slice(nonce), b"", plain, (&*tag).into())
                .map_err(|_| invalid("Shadowsocks 2022 UDP authentication failed"))?;
            plain.split_at_mut(16)
        } else {
            if packet.len() < 16 + TAG_LEN {
                return Err(invalid("truncated Shadowsocks 2022 UDP packet"));
            }
            let (header, rest) = packet.split_at_mut(16);
            let block = Block::<Aes128>::from_mut_slice(header);
            match kind {
                ShadowsocksCipher::Aes128Gcm => {
                    Aes128::new_from_slice(key).unwrap().decrypt_block(block)
                }
                ShadowsocksCipher::Aes256Gcm => {
                    Aes256::new_from_slice(key).unwrap().decrypt_block(block)
                }
                ShadowsocksCipher::ChaCha20Poly1305 => unreachable!(),
            }
            let mut cipher = session_cipher(kind, key, &header[..8]);
            cipher.nonce.copy_from_slice(&header[4..]);
            let (plain, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
            cipher.decrypt_in_place_slice(plain, tag)?;
            (header, plain)
        };
        let (fixed, rest) = body
            .split_at_checked(19)
            .ok_or_else(|| invalid("truncated Shadowsocks 2022 UDP response header"))?;
        check_server_header(fixed)?;
        if fixed[9..17] != self.client_id || header[..8] == self.client_id {
            return Err(invalid("Shadowsocks 2022 UDP session mismatch"));
        }
        let padding = u16::from_be_bytes(fixed[17..19].try_into().unwrap());
        let mut data = rest
            .get(usize::from(padding)..)
            .ok_or_else(|| invalid("truncated Shadowsocks 2022 UDP padding"))?;
        let addr = TargetAddr::read_socks_addr(&mut data).await?;
        let dst = out.get_mut(..data.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "receive buffer too small for Shadowsocks UDP packet",
            )
        })?;
        let mut servers = self.servers.lock().unwrap();
        let received = Instant::now();
        servers.retain(|_, (last, _)| received.duration_since(*last) < Duration::from_secs(61));
        let server_id = header[..8].try_into().unwrap();
        let (last, window) = servers
            .entry(server_id)
            .or_insert_with(|| (received, Window::default()));
        if !window.accept(u64::from_be_bytes(header[8..].try_into().unwrap())) {
            return Err(invalid(
                "duplicate or out-of-window Shadowsocks 2022 UDP packet",
            ));
        }
        *last = received;
        dst.copy_from_slice(data);
        Ok((data.len(), addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dialer::OutboundDialer,
        protocol::ss::{ShadowsocksConfig, ShadowsocksDialer},
    };
    use ring::aead;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn fixture(kind: ShadowsocksCipher, count: usize) -> (String, Vec<Vec<u8>>) {
        let keys: Vec<_> = (1..=count).map(|n| vec![n as u8; kind.key_len()]).collect();
        (
            keys.iter()
                .map(|key| STANDARD.encode(key))
                .collect::<Vec<_>>()
                .join(":"),
            keys,
        )
    }

    // An independent AEAD implementation for decoding client chunks and producing server traffic.
    fn peer_key(kind: ShadowsocksCipher, key: &[u8], salt: &[u8]) -> aead::LessSafeKey {
        let key = blake3::derive_key("shadowsocks 2022 session subkey", &[key, salt].concat());
        let algorithm = match kind {
            ShadowsocksCipher::Aes128Gcm => &aead::AES_128_GCM,
            ShadowsocksCipher::Aes256Gcm => &aead::AES_256_GCM,
            ShadowsocksCipher::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        };
        aead::LessSafeKey::new(aead::UnboundKey::new(algorithm, &key[..kind.key_len()]).unwrap())
    }

    fn seal(key: &aead::LessSafeKey, counter: u8, mut body: Vec<u8>) -> Vec<u8> {
        let mut nonce = [0; 12];
        nonce[0] = counter;
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            &mut body,
        )
        .unwrap();
        body
    }

    async fn read_chunk(
        stream: &mut tokio::net::TcpStream,
        key: &aead::LessSafeKey,
        counter: u8,
        len: usize,
    ) -> Vec<u8> {
        let mut bytes = vec![0; len + TAG_LEN];
        stream.read_exact(&mut bytes).await.unwrap();
        let mut nonce = [0; 12];
        nonce[0] = counter;
        key.open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::empty(),
            &mut bytes,
        )
        .unwrap()
        .to_vec()
    }

    fn decrypt_block(key: &[u8], bytes: &mut [u8]) {
        let block = Block::<Aes128>::from_mut_slice(bytes);
        if key.len() == 16 {
            Aes128::new_from_slice(key).unwrap().decrypt_block(block);
        } else {
            Aes256::new_from_slice(key).unwrap().decrypt_block(block);
        }
    }

    #[tokio::test]
    async fn tcp_handshake_eih_and_bidirectional_chunks() {
        for (kind, method, count) in [
            (ShadowsocksCipher::Aes128Gcm, "2022-blake3-aes-128-gcm", 1),
            (ShadowsocksCipher::Aes128Gcm, "2022-blake3-aes-128-gcm", 3),
            (ShadowsocksCipher::Aes256Gcm, "2022-blake3-aes-256-gcm", 2),
            (
                ShadowsocksCipher::ChaCha20Poly1305,
                "2022-blake3-chacha20-poly1305",
                1,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (password, keys) = fixture(kind, count);
            let cfg = ShadowsocksConfig::parse(
                TargetAddr::Ip(listener.local_addr().unwrap()),
                method,
                password,
            )
            .unwrap();
            let target = TargetAddr::domain("example.org", 443);
            let mut stream = ShadowsocksDialer::new(cfg).dial_tcp(&target).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut salt = vec![0; kind.key_len()];
            peer.read_exact(&mut salt).await.unwrap();
            for pair in keys.windows(2) {
                let mut id = [0; 16];
                peer.read_exact(&mut id).await.unwrap();
                let identity = blake3::derive_key(
                    "shadowsocks 2022 identity subkey",
                    &[pair[0].as_slice(), &salt].concat(),
                );
                decrypt_block(&identity[..kind.key_len()], &mut id);
                assert_eq!(id, blake3::hash(&pair[1]).as_bytes()[..16]);
            }
            let user = keys.last().unwrap();
            let writer = peer_key(kind, user, &salt);
            let fixed = read_chunk(&mut peer, &writer, 0, 11).await;
            assert_eq!(fixed[0], 0);
            assert!(validate_timestamp(
                u64::from_be_bytes(fixed[1..9].try_into().unwrap()),
                now().unwrap()
            ));
            let len = u16::from_be_bytes(fixed[9..].try_into().unwrap());
            let variable = read_chunk(&mut peer, &writer, 1, usize::from(len)).await;
            let mut addr = variable.as_slice();
            assert_eq!(
                TargetAddr::read_socks_addr(&mut addr).await.unwrap(),
                target
            );
            let padding = addr.read_u16().await.unwrap();
            assert!((1..=900).contains(&padding));
            assert_eq!(addr.len(), usize::from(padding));

            stream.write_all(b"ping").await.unwrap();
            assert_eq!(read_chunk(&mut peer, &writer, 2, 2).await, [0, 4]);
            assert_eq!(read_chunk(&mut peer, &writer, 3, 4).await, b"ping");
            let long = vec![42; usize::from(u16::MAX)];
            let (sent, received) = tokio::join!(stream.write_all(&long), async {
                assert_eq!(read_chunk(&mut peer, &writer, 4, 2).await, [0xff, 0xff]);
                read_chunk(&mut peer, &writer, 5, long.len()).await
            });
            sent.unwrap();
            assert_eq!(received, long);
            let mut response = vec![9; kind.key_len()];
            let reader = peer_key(kind, user, &response);
            let fixed = [&[1][..], &now().unwrap().to_be_bytes(), &salt, &[0, 4]].concat();
            response.extend(seal(&reader, 0, fixed));
            response.extend(seal(&reader, 1, b"pong".to_vec()));
            response.extend(seal(&reader, 2, vec![0xff, 0xff]));
            response.extend(seal(&reader, 3, long.clone()));
            let (sent, received) = tokio::join!(peer.write_all(&response), async {
                let mut first = [0; 4];
                stream.read_exact(&mut first).await.unwrap();
                assert_eq!(&first, b"pong");
                let mut data = vec![0; long.len()];
                stream.read_exact(&mut data).await.unwrap();
                data
            });
            sent.unwrap();
            assert_eq!(received, long);
        }
    }

    #[test]
    fn rejects_unbound_stale_and_unauthenticated_response_headers() {
        let kind = ShadowsocksCipher::Aes128Gcm;
        let key = [4; 16];
        let salt = [3; 16];
        let reader = peer_key(kind, &key, &salt);
        let now = now().unwrap();
        for (ty, timestamp, echo, corrupt) in [
            (0, now, 2, false),
            (1, now - 31, 2, false),
            (1, now + 60, 2, false),
            (1, now, 9, false),
            (1, now, 2, true),
        ] {
            let fixed = [&[ty][..], &timestamp.to_be_bytes(), &[echo; 16], &[0, 1]].concat();
            let mut header = [salt.to_vec(), seal(&reader, 0, fixed)].concat();
            if corrupt {
                *header.last_mut().unwrap() ^= 1;
            }
            assert_eq!(
                response(kind, &key, &[2; 16], &mut header)
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[tokio::test]
    async fn aes_udp_eih_and_reference_peer_roundtrip() {
        use crate::dialer::OutboundUdpDialer;
        use marmo_proto::shadowsocks::{self as peer, Direction, Method};
        for (kind, method, count) in [
            (ShadowsocksCipher::Aes128Gcm, Method::Aes128Gcm, 1),
            (ShadowsocksCipher::Aes128Gcm, Method::Aes128Gcm, 2),
            (ShadowsocksCipher::Aes256Gcm, Method::Aes256Gcm, 3),
        ] {
            let (password, keys) = fixture(kind, count);
            let user = keys.last().unwrap();
            let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let cfg = ShadowsocksConfig::parse(
                TargetAddr::Ip(server.local_addr().unwrap()),
                method.as_str(),
                password,
            )
            .unwrap();
            let socket = ShadowsocksDialer::new(cfg).dial_udp().await.unwrap();
            let target = TargetAddr::domain("example.org", 53);
            let mut session_id = None;
            for packet_id in 0..2 {
                socket.send_to(b"query", &target).await.unwrap();
                let mut wire = [0; 512];
                let (size, client) = server.recv_from(&mut wire).await.unwrap();
                let mut header = wire[..16].to_vec();
                decrypt_block(&keys[0], &mut header);
                for (layer, pair) in keys.windows(2).enumerate() {
                    let mut id = wire[16 + layer * 16..32 + layer * 16].to_vec();
                    decrypt_block(&pair[0], &mut id);
                    for (b, h) in id.iter_mut().zip(&header) {
                        *b ^= h;
                    }
                    assert_eq!(id, blake3::hash(&pair[1]).as_bytes()[..16]);
                }
                // Strip identity headers exactly as a relay would before handing off to the user.
                encrypt_block(user, Block::<Aes128>::from_mut_slice(&mut header));
                let packet = [header.as_slice(), &wire[16 * count..size]].concat();
                let mut plaintext = [0; 512];
                let request = peer::decode_udp_packet(
                    method,
                    user,
                    &packet,
                    Direction::ClientToServer,
                    None,
                    &mut plaintext,
                )
                .unwrap();
                assert_eq!(request.packet_id, packet_id);
                assert_eq!(
                    *session_id.get_or_insert(request.session_id),
                    request.session_id
                );
                assert_eq!(request.payload, b"query");
                assert_eq!(
                    request.destination,
                    marmo_net::Endpoint::from_domain("example.org", 53).unwrap()
                );
                let answer = peer::UdpPacket {
                    direction: Direction::ServerToClient,
                    session_id: [7; 8],
                    packet_id,
                    client_session_id: session_id,
                    destination: &request.destination,
                    payload: b"answer",
                    padding_len: 13,
                    timestamp: now().unwrap(),
                };
                let n = peer::encode_udp_packet(method, user, &answer, &mut wire).unwrap();
                server.send_to(&wire[..n], client).await.unwrap();
                let mut buf = [0; 64];
                let (len, source) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(source, target);
                assert_eq!(&buf[..len], b"answer");
                server.send_to(&wire[..n], client).await.unwrap();
                assert_eq!(
                    socket.recv_from(&mut buf).await.unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
            }
        }
    }

    #[tokio::test]
    async fn xchacha_udp_session_binding_timestamps_and_replay_windows() {
        let kind = ShadowsocksCipher::ChaCha20Poly1305;
        let (password, keys) = fixture(kind, 1);
        let session = UdpSession::new(Arc::new(Keys::parse(kind, &password).unwrap()));
        let target = TargetAddr::domain("example.org", 53);
        let aead = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
        let mut last_nonce = None;
        for id in 0u64..2 {
            let packet = session.encode(kind, &target, b"query").unwrap();
            let (nonce, encrypted) = packet.split_at(24);
            assert_ne!(last_nonce.as_deref(), Some(nonce));
            last_nonce = Some(nonce.to_vec());
            let mut body = encrypted.to_vec();
            aead.decrypt_in_place(XNonce::from_slice(nonce), b"", &mut body)
                .unwrap();
            assert_eq!(body[..8], session.client_id);
            assert_eq!(body[8..16], id.to_be_bytes());
            assert_eq!(body[16], 0);
            assert_eq!(body[25..27], [0, 0]);
            let mut data = &body[27..];
            assert_eq!(
                TargetAddr::read_socks_addr(&mut data).await.unwrap(),
                target
            );
            assert_eq!(data, b"query");
        }
        let mut buf = [0; 16];
        let now = now().unwrap();
        let reply = |server: u8, id: u64, timestamp: u64, client: [u8; 8]| {
            let mut body = [
                &[server; 8][..],
                &id.to_be_bytes(),
                &[1],
                &timestamp.to_be_bytes(),
                &client,
                &[0, 0],
            ]
            .concat();
            target.write_socks_addr(&mut body).unwrap();
            body.extend_from_slice(b"reply");
            let nonce: [u8; 24] = rand::random();
            aead.encrypt_in_place((&nonce).into(), b"", &mut body)
                .unwrap();
            [nonce.as_slice(), &body].concat()
        };
        let valid = reply(9, 100, now, session.client_id);
        let mut corrupt = valid.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        for mut bad in [
            corrupt,
            reply(9, 100, now - 31, session.client_id),
            reply(9, 100, now, [8; 8]),
        ] {
            assert!(session.decode(kind, &mut bad, &mut buf).await.is_err());
        }
        for mut good in [
            valid.clone(),
            reply(9, 99, now, session.client_id),
            reply(10, 100, now, session.client_id),
        ] {
            assert_eq!(
                session.decode(kind, &mut good, &mut buf).await.unwrap(),
                (5, target.clone())
            );
            assert_eq!(&buf[..5], b"reply");
        }
        for mut bad in [valid, reply(9, 0, now, session.client_id)] {
            assert!(session.decode(kind, &mut bad, &mut buf).await.is_err());
        }
    }
}
