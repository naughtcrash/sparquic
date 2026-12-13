use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token, Waker};
use quiche::h3::NameValue;
use ring::rand::{SecureRandom, SystemRandom};

const MAX_DATAGRAM_SIZE: usize = 1472;
const HEALTH_JSON: &[u8; 40] = b"{\"status\":\"ok\",\"server\":\"quiche-0.30.1\"}";
const ECHO_PREFIX: &[u8] = b"QUIC ECHO: ";

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sig(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

#[derive(Clone)]
struct ServerOpts {
    port: u16,
    workers: usize,
    cert_path: String,
    key_path: String,
    mtls_ca: Option<String>,
    www_dir: Option<PathBuf>,
    force_retry: bool,
}

struct PartialStream {
    headers: Option<Vec<quiche::h3::Header>>,
    body: Vec<u8>,
    written: usize,
}

struct RawStreamBuf {
    req_buf: Vec<u8>,
    resp_buf: Vec<u8>,
    written: usize,
    ready_to_send: bool,
}

struct Client {
    conn: quiche::Connection,
    http3_conn: Option<quiche::h3::Connection>,
    is_h3: Option<bool>,
    h3_partials: HashMap<u64, PartialStream>,
    h3_post_bodies: HashMap<u64, Vec<u8>>,
    raw_streams: HashMap<u64, RawStreamBuf>,
}

struct InboundPkt {
    from: SocketAddr,
    data: Vec<u8>,
}

fn parse_args() -> ServerOpts {
    let mut opts = ServerOpts {
        port: 4433,
        workers: 1,
        cert_path: String::new(),
        key_path: String::new(),
        mtls_ca: None,
        www_dir: None,
        force_retry: false,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                opts.port = args[i].parse().expect("valid --port");
            }
            "--workers" => {
                i += 1;
                opts.workers = args[i].parse::<usize>().expect("valid --workers").clamp(1, 4);
            }
            "--cert" => {
                i += 1;
                opts.cert_path = args[i].clone();
            }
            "--key" => {
                i += 1;
                opts.key_path = args[i].clone();
            }
            "--mtls-ca" => {
                i += 1;
                opts.mtls_ca = Some(args[i].clone());
            }
            "--www" => {
                i += 1;
                opts.www_dir = Some(PathBuf::from(&args[i]));
            }
            "--retry" => {
                opts.force_retry = true;
            }
            _ => {}
        }
        i += 1;
    }
    opts
}

fn tune_udp_socket(sock: &StdUdpSocket) {
    let fd = sock.as_raw_fd();
    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        for sz in [6 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024] {
            let v: libc::c_int = sz;
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &v as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
            {
                break;
            }
        }
        for sz in [6 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024] {
            let v: libc::c_int = sz;
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &v as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
            {
                break;
            }
        }
    }
}

fn build_quiche_config(opts: &ServerOpts) -> quiche::Config {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("quiche::Config::new");
    config
        .load_cert_chain_from_pem_file(&opts.cert_path)
        .expect("load_cert_chain_from_pem_file");
    config
        .load_priv_key_from_pem_file(&opts.key_path)
        .expect("load_priv_key_from_pem_file");
    if let Some(ref ca) = opts.mtls_ca {
        config
            .load_verify_locations_from_file(ca)
            .expect("load_verify_locations_from_file");
        config.verify_peer(true);
    } else {
        config.verify_peer(false);
    }
    config
        .set_application_protos(&[b"h3", b"spark-quic", b"hq-interop", b"hq-29"])
        .expect("set_application_protos");
    config.set_max_idle_timeout(30_000);
    config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
    config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
    config.set_initial_max_data(4_194_304);
    config.set_initial_max_stream_data_bidi_local(524_288);
    config.set_initial_max_stream_data_bidi_remote(524_288);
    config.set_initial_max_stream_data_uni(524_288);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(100);
    config.set_ack_delay_exponent(3);
    config.set_max_ack_delay(25);
    config.set_active_connection_id_limit(4);
    config
}

fn mint_token(hdr: &quiche::Header, src: &SocketAddr, key: &ring::hmac::Key) -> Vec<u8> {
    let mut raw = Vec::with_capacity(64);
    raw.extend_from_slice(b"quiche");
    match src.ip() {
        std::net::IpAddr::V4(a) => raw.extend_from_slice(&a.octets()),
        std::net::IpAddr::V6(a) => raw.extend_from_slice(&a.octets()),
    }
    raw.extend_from_slice(&src.port().to_be_bytes());
    raw.push(hdr.dcid.len() as u8);
    raw.extend_from_slice(&hdr.dcid);
    let tag = ring::hmac::sign(key, &raw);
    raw.extend_from_slice(tag.as_ref());
    raw
}

fn validate_token<'a>(
    src: &SocketAddr,
    token: &'a [u8],
    key: &ring::hmac::Key,
) -> Option<quiche::ConnectionId<'a>> {
    if token.len() < 6 + 4 + 2 + 1 + 32 || &token[..6] != b"quiche" {
        return None;
    }
    let split = token.len() - 32;
    let (data, sig) = token.split_at(split);
    if ring::hmac::verify(key, data, sig).is_err() {
        return None;
    }
    let mut pos = 6;
    match src.ip() {
        std::net::IpAddr::V4(a) => {
            if pos + 4 > data.len() || &data[pos..pos + 4] != a.octets() {
                return None;
            }
            pos += 4;
        }
        std::net::IpAddr::V6(a) => {
            if pos + 16 > data.len() || &data[pos..pos + 16] != a.octets() {
                return None;
            }
            pos += 16;
        }
    }
    if pos + 3 > data.len() {
        return None;
    }
    let port = u16::from_be_bytes([data[pos], data[pos + 1]]);
    if port != src.port() {
        return None;
    }
    pos += 2;
    let dcid_len = data[pos] as usize;
    pos += 1;
    if pos + dcid_len != data.len() {
        return None;
    }
    Some(quiche::ConnectionId::from_ref(&data[pos..pos + dcid_len]))
}

fn shard_for_packet(pkt: &[u8], from: &SocketAddr, num_workers: usize) -> usize {
    if num_workers <= 1 || pkt.len() < 10 {
        return 0;
    }
    let first = pkt[0];
    if (first & 0x80) == 0 {
        return (pkt[1] as usize) % num_workers;
    }
    let ver = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let pt_bits = (first & 0x30) >> 4;
    let dcid_len = pkt[5] as usize;
    let is_hs = (ver == 0x0000_0001 && pt_bits == 2) || (ver == 0x6b33_43cf && pt_bits == 3);
    if is_hs && (1..=20).contains(&dcid_len) {
        return (pkt[6] as usize) % num_workers;
    }
    let mut h: u32 = 0x811c_9dc5;
    match from.ip() {
        std::net::IpAddr::V4(a) => {
            for b in a.octets() {
                h = (h ^ (b as u32)).wrapping_mul(0x0100_0193);
            }
        }
        std::net::IpAddr::V6(a) => {
            for b in a.octets() {
                h = (h ^ (b as u32)).wrapping_mul(0x0100_0193);
            }
        }
    }
    let p = from.port();
    h = (h ^ ((p & 0xff) as u32)).wrapping_mul(0x0100_0193);
    h = (h ^ ((p >> 8) as u32)).wrapping_mul(0x0100_0193);
    (h as usize) % num_workers
}

fn fail_h3_response(client: &mut Client, stream_id: u64, phase: &str, error: quiche::h3::Error) {
    eprintln!("HTTP/3 stream {stream_id}: failed to send {phase}: {error:?}");
    client.h3_partials.remove(&stream_id);
    let _ = client.conn.stream_shutdown(
        stream_id,
        quiche::Shutdown::Write,
        quiche::h3::WireErrorCode::InternalError as u64,
    );
}

fn flush_h3_writable(client: &mut Client, stream_id: u64) {
    let h3 = match client.http3_conn.as_mut() {
        Some(v) => v,
        None => return,
    };
    let resp = match client.h3_partials.get_mut(&stream_id) {
        Some(v) => v,
        None => return,
    };
    if let Some(ref headers) = resp.headers {
        match h3.send_response(&mut client.conn, stream_id, headers, resp.body.is_empty()) {
            Ok(_) => {
                resp.headers = None;
                if resp.body.is_empty() {
                    client.h3_partials.remove(&stream_id);
                    return;
                }
            }
            Err(quiche::h3::Error::StreamBlocked) | Err(quiche::h3::Error::Done) => return,
            Err(error) => {
                fail_h3_response(client, stream_id, "headers", error);
                return;
            }
        }
    }
    while resp.written < resp.body.len() {
        match h3.send_body(&mut client.conn, stream_id, &resp.body[resp.written..], true) {
            Ok(0) => return,
            Ok(w) => {
                resp.written += w;
                if resp.written == resp.body.len() {
                    client.h3_partials.remove(&stream_id);
                    return;
                }
            }
            Err(quiche::h3::Error::Done) | Err(quiche::h3::Error::StreamBlocked) => return,
            Err(error) => {
                fail_h3_response(client, stream_id, "body", error);
                return;
            }
        }
    }
}

fn queue_h3_response(
    client: &mut Client,
    stream_id: u64,
    status: u16,
    content_type: &[u8],
    body: Vec<u8>,
) {
    let status_s = status.to_string();
    let len_s = body.len().to_string();
    let headers = vec![
        quiche::h3::Header::new(b":status", status_s.as_bytes()),
        quiche::h3::Header::new(b"server", b"quiche"),
        quiche::h3::Header::new(b"content-type", content_type),
        quiche::h3::Header::new(b"content-length", len_s.as_bytes()),
    ];
    client.h3_partials.insert(
        stream_id,
        PartialStream {
            headers: Some(headers),
            body,
            written: 0,
        },
    );
    flush_h3_writable(client, stream_id);
}

fn handle_h3_headers(
    client: &mut Client,
    stream_id: u64,
    headers: &[quiche::h3::Header],
    www_dir: &Option<PathBuf>,
) {
    let mut method = b"GET".as_slice();
    let mut path = b"/".as_slice();
    for h in headers {
        if h.name() == b":method" {
            method = h.value();
        } else if h.name() == b":path" {
            path = h.value();
        }
    }
    if path == b"/healthz" {
        queue_h3_response(
            client,
            stream_id,
            200,
            b"application/json",
            HEALTH_JSON.to_vec(),
        );
        return;
    }
    if method == b"POST" || method == b"PUT" {
        client.h3_post_bodies.insert(stream_id, Vec::new());
        return;
    }
    if let Some(ref root) = www_dir {
        let rel = std::str::from_utf8(path)
            .unwrap_or("/")
            .trim_start_matches('/');
        let rel = if rel.is_empty() { "index.html" } else { rel };
        if rel.contains("..") {
            queue_h3_response(
                client,
                stream_id,
                403,
                b"text/plain;charset=utf-8",
                b"403 Forbidden\n".to_vec(),
            );
            return;
        }
        let full = root.join(rel);
        match fs::read(&full) {
            Ok(bytes) => {
                queue_h3_response(
                    client,
                    stream_id,
                    200,
                    b"application/octet-stream",
                    bytes,
                );
            }
            Err(_) => {
                queue_h3_response(
                    client,
                    stream_id,
                    404,
                    b"text/plain;charset=utf-8",
                    b"404 Not Found\n".to_vec(),
                );
            }
        }
        return;
    }
    let mut body = b"ECHO: ".to_vec();
    body.extend_from_slice(path);
    queue_h3_response(client, stream_id, 200, b"text/plain;charset=utf-8", body);
}

fn flush_raw_writable(client: &mut Client, stream_id: u64) {
    let st = match client.raw_streams.get_mut(&stream_id) {
        Some(v) if v.ready_to_send => v,
        _ => return,
    };
    while st.written < st.resp_buf.len() {
        match client
            .conn
            .stream_send(stream_id, &st.resp_buf[st.written..], true)
        {
            Ok(w) => {
                st.written += w;
                if st.written >= st.resp_buf.len() {
                    client.raw_streams.remove(&stream_id);
                    return;
                }
            }
            Err(quiche::Error::Done) => return,
            Err(_) => {
                client.raw_streams.remove(&stream_id);
                return;
            }
        }
    }
}

struct ShardEngine {
    shard_id: usize,
    num_workers: usize,
    local_addr: SocketAddr,
    opts: ServerOpts,
    config: quiche::Config,
    h3_config: quiche::h3::Config,
    rng: SystemRandom,
    retry_key: ring::hmac::Key,
    clients: HashMap<quiche::ConnectionId<'static>, Client>,
    dirty: HashSet<quiche::ConnectionId<'static>>,
    stream_tmp: Vec<u8>,
    out_buf: [u8; MAX_DATAGRAM_SIZE],
}

impl ShardEngine {
    fn new(shard_id: usize, num_workers: usize, local_addr: SocketAddr, opts: ServerOpts) -> Self {
        let config = build_quiche_config(&opts);
        let h3_config = quiche::h3::Config::new().expect("h3::Config::new");
        let rng = SystemRandom::new();
        let retry_key = ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &rng).unwrap();
        Self {
            shard_id,
            num_workers,
            local_addr,
            opts,
            config,
            h3_config,
            rng,
            retry_key,
            clients: HashMap::with_capacity(1024),
            dirty: HashSet::with_capacity(256),
            stream_tmp: vec![0u8; 32768],
            out_buf: [0u8; MAX_DATAGRAM_SIZE],
        }
    }

    fn process_packet(&mut self, pkt_buf: &mut [u8], from: SocketAddr, tx_sock: &StdUdpSocket) {
        let hdr = match quiche::Header::from_slice(pkt_buf, 8) {
            Ok(v) => v,
            Err(_) => return,
        };

        let dcid_owned: quiche::ConnectionId<'static> = hdr.dcid.to_vec().into();
        if !self.clients.contains_key(&dcid_owned) {
            if hdr.ty != quiche::Type::Initial {
                return;
            }
            if !quiche::version_is_supported(hdr.version) {
                if let Ok(len) = quiche::negotiate_version(&hdr.scid, &hdr.dcid, &mut self.out_buf)
                {
                    let _ = tx_sock.send_to(&self.out_buf[..len], from);
                }
                return;
            }

            let mut scid_raw = [0u8; 8];
            if self.rng.fill(&mut scid_raw).is_err() {
                return;
            }
            if self.num_workers > 1 {
                scid_raw[0] = (scid_raw[0] & 0xfc) | ((self.shard_id as u8) & 0x03);
            }

            let mut odcid: Option<quiche::ConnectionId<'static>> = None;
            if self.opts.force_retry {
                let token = match hdr.token.as_ref() {
                    Some(t) => t,
                    None => return,
                };
                if token.is_empty() {
                    let new_token = mint_token(&hdr, &from, &self.retry_key);
                    let new_scid = quiche::ConnectionId::from_ref(&scid_raw);
                    if let Ok(len) = quiche::retry(
                        &hdr.scid,
                        &hdr.dcid,
                        &new_scid,
                        &new_token,
                        hdr.version,
                        &mut self.out_buf,
                    ) {
                        let _ = tx_sock.send_to(&self.out_buf[..len], from);
                    }
                    return;
                }
                match validate_token(&from, token, &self.retry_key) {
                    Some(orig) => {
                        odcid = Some(orig.into_owned());
                        if hdr.dcid.len() == 8 {
                            scid_raw.copy_from_slice(&hdr.dcid);
                            if self.num_workers > 1 {
                                scid_raw[0] =
                                    (scid_raw[0] & 0xfc) | ((self.shard_id as u8) & 0x03);
                            }
                        }
                    }
                    None => return,
                }
            }

            let scid_owned: quiche::ConnectionId<'static> = scid_raw.to_vec().into();
            let conn = match quiche::accept(
                &scid_owned,
                odcid.as_ref(),
                self.local_addr,
                from,
                &mut self.config,
            ) {
                Ok(c) => c,
                Err(_) => return,
            };
            self.clients.insert(
                scid_owned.clone(),
                Client {
                    conn,
                    http3_conn: None,
                    is_h3: None,
                    h3_partials: HashMap::new(),
                    h3_post_bodies: HashMap::new(),
                    raw_streams: HashMap::new(),
                },
            );
            self.handle_conn_rx(&scid_owned, pkt_buf, from);
        } else {
            self.handle_conn_rx(&dcid_owned, pkt_buf, from);
        }
    }

    fn handle_conn_rx(
        &mut self,
        cid: &quiche::ConnectionId<'static>,
        pkt_buf: &mut [u8],
        from: SocketAddr,
    ) {
        self.dirty.insert(cid.clone());
        let client = match self.clients.get_mut(cid) {
            Some(c) => c,
            None => return,
        };
        let recv_info = quiche::RecvInfo {
            to: self.local_addr,
            from,
        };
        if client.conn.recv(pkt_buf, recv_info).is_err() {
            return;
        }

        if (client.conn.is_in_early_data() || client.conn.is_established())
            && client.is_h3.is_none()
        {
            let proto = client.conn.application_proto();
            if proto == b"h3" {
                if let Ok(h3c) =
                    quiche::h3::Connection::with_transport(&mut client.conn, &self.h3_config)
                {
                    client.http3_conn = Some(h3c);
                    client.is_h3 = Some(true);
                }
            } else if !proto.is_empty() {
                client.is_h3 = Some(false);
            }
        }

        match client.is_h3 {
            Some(true) => {
                if !client.h3_partials.is_empty() {
                    let sids: Vec<u64> = client.h3_partials.keys().copied().collect();
                    for sid in sids {
                        flush_h3_writable(client, sid);
                    }
                }
                loop {
                    let h3 = client.http3_conn.as_mut().unwrap();
                    match h3.poll(&mut client.conn) {
                        Ok((sid, quiche::h3::Event::Headers { list, .. })) => {
                            // A delayed stream FIN can set more_frames on a bodyless GET.
                            handle_h3_headers(client, sid, &list, &self.opts.www_dir);
                        }
                        Ok((sid, quiche::h3::Event::Data)) => {
                            let h3 = client.http3_conn.as_mut().unwrap();
                            while let Ok(read) =
                                h3.recv_body(&mut client.conn, sid, &mut self.stream_tmp)
                            {
                                if let Some(acc) = client.h3_post_bodies.get_mut(&sid) {
                                    acc.extend_from_slice(&self.stream_tmp[..read]);
                                }
                            }
                        }
                        Ok((sid, quiche::h3::Event::Finished)) => {
                            if let Some(body) = client.h3_post_bodies.remove(&sid) {
                                queue_h3_response(
                                    client,
                                    sid,
                                    200,
                                    b"text/plain;charset=utf-8",
                                    body,
                                );
                            }
                        }
                        Ok((_, quiche::h3::Event::Reset { .. }))
                        | Ok((_, quiche::h3::Event::PriorityUpdate))
                        | Ok((_, quiche::h3::Event::GoAway)) => {}
                        Err(quiche::h3::Error::Done) => break,
                        Err(_) => break,
                    }
                }
            }
            Some(false) => {
                let writable: Vec<u64> = client.conn.writable().collect();
                for sid in writable {
                    flush_raw_writable(client, sid);
                }
                let readable: Vec<u64> = client.conn.readable().collect();
                for sid in readable {
                    while let Ok((read, fin)) =
                        client.conn.stream_recv(sid, &mut self.stream_tmp)
                    {
                        let entry = client.raw_streams.entry(sid).or_insert_with(|| RawStreamBuf {
                            req_buf: Vec::with_capacity(256),
                            resp_buf: Vec::new(),
                            written: 0,
                            ready_to_send: false,
                        });
                        if read > 0 {
                            entry.req_buf.extend_from_slice(&self.stream_tmp[..read]);
                        }
                        if fin && !entry.ready_to_send {
                            let mut resp = Vec::with_capacity(ECHO_PREFIX.len() + entry.req_buf.len());
                            resp.extend_from_slice(ECHO_PREFIX);
                            resp.extend_from_slice(&entry.req_buf);
                            entry.resp_buf = resp;
                            entry.ready_to_send = true;
                        }
                    }
                    flush_raw_writable(client, sid);
                }
            }
            None => {}
        }
    }

    fn flush_dirty_and_timers(&mut self, _timed_out: bool, tx_sock: &StdUdpSocket) -> Option<Duration> {
        for (cid, c) in self.clients.iter_mut() {
            if c.conn.timeout() == Some(Duration::ZERO) {
                c.conn.on_timeout();
                self.dirty.insert(cid.clone());
            }
        }

        let mut closed = Vec::new();
        for cid in self.dirty.drain() {
            if let Some(client) = self.clients.get_mut(&cid) {
                if client.is_h3 == Some(true) && !client.h3_partials.is_empty() {
                    let sids: Vec<u64> = client.h3_partials.keys().copied().collect();
                    for sid in sids {
                        flush_h3_writable(client, sid);
                    }
                } else if client.is_h3 == Some(false) && !client.raw_streams.is_empty() {
                    let writable: Vec<u64> = client.conn.writable().collect();
                    for sid in writable {
                        flush_raw_writable(client, sid);
                    }
                }
                loop {
                    match client.conn.send(&mut self.out_buf) {
                        Ok((write, send_info)) => {
                            let _ = tx_sock.send_to(&self.out_buf[..write], send_info.to);
                        }
                        Err(quiche::Error::Done) => break,
                        Err(_) => {
                            let _ = client.conn.close(false, 0x1, b"fail");
                            break;
                        }
                    }
                }
                if client.conn.is_closed() {
                    closed.push(cid);
                }
            }
        }
        for cid in closed {
            self.clients.remove(&cid);
        }

        self.clients
            .values()
            .filter_map(|c| c.conn.timeout())
            .min()
            .or(Some(Duration::from_millis(50)))
    }
}

fn run_single_worker(opts: ServerOpts) {
    let bind_addr: SocketAddr = format!("127.0.0.1:{}", opts.port).parse().unwrap();
    let std_sock = StdUdpSocket::bind(bind_addr).expect("bind UDP");
    std_sock.set_nonblocking(true).unwrap();
    tune_udp_socket(&std_sock);
    let tx_sock = std_sock.try_clone().unwrap();
    let mut mio_sock = UdpSocket::from_std(std_sock);

    let mut poll = Poll::new().unwrap();
    let mut events = Events::with_capacity(512);
    poll.registry()
        .register(&mut mio_sock, Token(0), Interest::READABLE)
        .unwrap();

    let mut engine = ShardEngine::new(0, 1, bind_addr, opts.clone());
    let mut rx_buf = [0u8; 65535];
    println!(
        "Cloudflare quiche v0.30.1 listening on 127.0.0.1:{} (1 worker)",
        opts.port
    );

    let mut next_timeout = Some(Duration::from_millis(50));
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let t0 = Instant::now();
        if let Err(e) = poll.poll(&mut events, next_timeout) {
            if e.kind() == io::ErrorKind::Interrupted {
                break;
            }
        }
        let timed_out = events.is_empty()
            || next_timeout.map(|d| t0.elapsed() >= d).unwrap_or(false);

        loop {
            match mio_sock.recv_from(&mut rx_buf) {
                Ok((len, from)) => {
                    engine.process_packet(&mut rx_buf[..len], from, &tx_sock);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        next_timeout = engine.flush_dirty_and_timers(timed_out, &tx_sock);
    }
}

fn run_multi_worker(opts: ServerOpts) {
    let bind_addr: SocketAddr = format!("127.0.0.1:{}", opts.port).parse().unwrap();
    let std_sock = StdUdpSocket::bind(bind_addr).expect("bind UDP");
    std_sock.set_nonblocking(true).unwrap();
    tune_udp_socket(&std_sock);

    let n = opts.workers;
    let mut senders = Vec::with_capacity(n - 1);
    let mut wakers = Vec::with_capacity(n - 1);
    let mut handles = Vec::with_capacity(n - 1);

    for wid in 1..n {
        let (tx, rx) = mpsc::channel::<InboundPkt>();
        let mut wpoll = Poll::new().unwrap();
        let waker = Arc::new(Waker::new(wpoll.registry(), Token(1)).unwrap());
        let tx_sock = std_sock.try_clone().unwrap();
        let w_opts = opts.clone();
        senders.push(tx);
        wakers.push(waker);

        handles.push(thread::spawn(move || {
            let mut wevents = Events::with_capacity(256);
            let mut engine = ShardEngine::new(wid, n, bind_addr, w_opts);
            let mut next_timeout = Some(Duration::from_millis(50));
            while !SHUTDOWN.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                let _ = wpoll.poll(&mut wevents, next_timeout);
                let timed_out = wevents.is_empty()
                    || next_timeout.map(|d| t0.elapsed() >= d).unwrap_or(false);
                while let Ok(mut pkt) = rx.try_recv() {
                    engine.process_packet(&mut pkt.data, pkt.from, &tx_sock);
                }
                next_timeout = engine.flush_dirty_and_timers(timed_out, &tx_sock);
            }
        }));
    }

    let tx_sock0 = std_sock.try_clone().unwrap();
    let mut mio_sock = UdpSocket::from_std(std_sock);
    let mut poll0 = Poll::new().unwrap();
    let mut events0 = Events::with_capacity(512);
    poll0
        .registry()
        .register(&mut mio_sock, Token(0), Interest::READABLE)
        .unwrap();

    let mut engine0 = ShardEngine::new(0, n, bind_addr, opts.clone());
    let mut rx_buf = [0u8; 65535];
    println!(
        "Cloudflare quiche v0.30.1 listening on 127.0.0.1:{} ({} workers)",
        opts.port, n
    );

    let mut next_timeout = Some(Duration::from_millis(25));
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let t0 = Instant::now();
        if let Err(e) = poll0.poll(&mut events0, next_timeout) {
            if e.kind() == io::ErrorKind::Interrupted {
                break;
            }
        }
        let timed_out = events0.is_empty()
            || next_timeout.map(|d| t0.elapsed() >= d).unwrap_or(false);
        let mut touched_workers = [false; 4];

        loop {
            match mio_sock.recv_from(&mut rx_buf) {
                Ok((len, from)) => {
                    let pkt = &mut rx_buf[..len];
                    let target = shard_for_packet(pkt, &from, n);
                    if target == 0 {
                        engine0.process_packet(pkt, from, &tx_sock0);
                    } else {
                        let _ = senders[target - 1].send(InboundPkt {
                            from,
                            data: pkt.to_vec(),
                        });
                        touched_workers[target] = true;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        for wid in 1..n {
            if touched_workers[wid] {
                let _ = wakers[wid - 1].wake();
            }
        }
        next_timeout = engine0.flush_dirty_and_timers(timed_out, &tx_sock0);
    }

    for w in &wakers {
        let _ = w.wake();
    }
    for h in handles {
        let _ = h.join();
    }
}

fn main() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_sig as *const () as usize);
        libc::signal(libc::SIGINT, handle_sig as *const () as usize);
    }
    let opts = parse_args();
    if opts.workers <= 1 {
        run_single_worker(opts);
    } else {
        run_multi_worker(opts);
    }
}
