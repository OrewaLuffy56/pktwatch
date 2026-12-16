use crate::decode::dns::{parse_dns_message, DnsMessage};
use crate::decode::http::{
    detect_ftp_cleartext_command, parse_http_stream, HttpMessage, HttpParseResult,
};
use crate::decode::pqc::{PqcAuditor, TlsFlowAudit};
use crate::decode::quic::{QuicInitialMeta, QuicInitialTracker};
use crate::decode::tcp_reassembly::{FlowKey, ReassemblerConfig, TcpHealthEvents, TcpReassembler};
use crate::decode::tls::{
    parse_tls_handshake_from_stream, ClientHelloInfo, ServerHelloInfo, TlsHandshake, TlsStreamParse,
};
use crate::decode::{DecodedPacket, NetworkInfo, TransportInfo};

#[derive(Debug, Clone)]
pub enum AppEvent {
    Dns(DnsMessage),
    Http {
        flow: FlowKey,
        message: HttpMessage,
    },
    FtpCredential {
        flow: FlowKey,
        command: &'static str,
    },
    TlsHandshake {
        flow: FlowKey,
        audit: Box<TlsFlowAudit>,
        client_hello: Option<Box<ClientHelloInfo>>,
        server_hello: Option<Box<ServerHelloInfo>>,
    },
}

#[derive(Debug, Clone)]
pub struct PacketAnalysis {
    pub decoded: DecodedPacket,
    pub tcp_health: TcpHealthEvents,
    pub reassembled_bytes: Vec<u8>,
    pub quic: Option<QuicInitialMeta>,
    pub app_events: Vec<AppEvent>,
}

pub struct ProtocolAnalyzer {
    pub reassembler: TcpReassembler,
    pub pqc_auditor: PqcAuditor,
    pub quic_tracker: QuicInitialTracker,
}

impl Default for ProtocolAnalyzer {
    fn default() -> Self {
        Self::new(ReassemblerConfig::default())
    }
}

impl ProtocolAnalyzer {
    pub fn new(reassembler_config: ReassemblerConfig) -> Self {
        Self {
            reassembler: TcpReassembler::new(reassembler_config),
            pqc_auditor: PqcAuditor::default(),
            quic_tracker: QuicInitialTracker::default(),
        }
    }

    pub fn set_local_ips(&mut self, local_ips: impl IntoIterator<Item = std::net::IpAddr>) {
        self.reassembler.set_local_ips(local_ips);
    }

    pub fn process_packet(&mut self, decoded: DecodedPacket) -> PacketAnalysis {
        let mut tcp_health = TcpHealthEvents::default();
        let mut reassembled_bytes = Vec::new();
        let mut quic_meta = None;
        let mut app_events = Vec::new();

        if let (Some(NetworkInfo::Ip { src_ip, dst_ip, .. }), Some(transport)) =
            (&decoded.network, &decoded.transport)
        {
            match transport {
                TransportInfo::Udp(udp) => {
                    if udp.src_port == 53 || udp.dst_port == 53 {
                        if let Ok(dns) = parse_dns_message(&decoded.payload) {
                            app_events.push(AppEvent::Dns(dns));
                        }
                    } else {
                        let flow = FlowKey {
                            src_ip: *src_ip,
                            src_port: udp.src_port,
                            dst_ip: *dst_ip,
                            dst_port: udp.dst_port,
                        };
                        let (meta, ch_opt) = self.quic_tracker.process_udp_payload(
                            flow,
                            &decoded.payload,
                            decoded.timestamp_ns,
                        );
                        quic_meta = meta;
                        if let Some(ch) = ch_opt {
                            let audit = self.pqc_auditor.on_quic_client_hello(
                                flow,
                                &ch,
                                decoded.timestamp_ns,
                            );
                            app_events.push(AppEvent::TlsHandshake {
                                flow,
                                audit: Box::new(audit),
                                client_hello: Some(Box::new(ch)),
                                server_hello: None,
                            });
                        }
                    }
                }
                TransportInfo::Tcp(tcp) => {
                    let flow = FlowKey {
                        src_ip: *src_ip,
                        src_port: tcp.src_port,
                        dst_ip: *dst_ip,
                        dst_port: tcp.dst_port,
                    };
                    let outcome = self.reassembler.ingest_with_bytes(
                        flow,
                        tcp,
                        &decoded.payload,
                        decoded.timestamp_ns,
                    );
                    tcp_health = outcome.health;
                    reassembled_bytes = outcome.contiguous_bytes;

                    if !decoded.payload.is_empty() && (tcp.dst_port == 21 || tcp.src_port == 21) {
                        if let Some(cmd) = detect_ftp_cleartext_command(&decoded.payload) {
                            app_events.push(AppEvent::FtpCredential { flow, command: cmd });
                        }
                    }

                    self.drain_tcp_stream(flow, decoded.timestamp_ns, &mut app_events);
                }
                _ => {}
            }
        }

        PacketAnalysis {
            decoded,
            tcp_health,
            reassembled_bytes,
            quic: quic_meta,
            app_events,
        }
    }

    fn drain_tcp_stream(&mut self, flow: FlowKey, ts_ns: i64, app_events: &mut Vec<AppEvent>) {
        // Bound iterations per packet so malformed streams cannot spin.
        for _ in 0..8 {
            let Some(buf) = self.reassembler.stream_buffer(&flow) else {
                break;
            };
            if buf.is_empty() {
                break;
            }

            // Skip TLS ChangeCipherSpec records (0x14 0x03 ..) cleanly if interleaved during HRR.
            if buf.first() == Some(&0x14) && buf.get(1) == Some(&0x03) {
                if let (Some(&hi), Some(&lo)) = (buf.get(3), buf.get(4)) {
                    let rec_len = usize::from(u16::from_be_bytes([hi, lo]));
                    let total = 5usize.saturating_add(rec_len);
                    if buf.len() >= total {
                        self.reassembler.consume(&flow, total);
                        continue;
                    }
                }
                break;
            }

            // Try TLS Handshake
            match parse_tls_handshake_from_stream(buf) {
                Ok(TlsStreamParse::Complete {
                    handshake,
                    consumed_bytes,
                }) => {
                    match *handshake {
                        TlsHandshake::ClientHello(ch) => {
                            let audit = self.pqc_auditor.on_client_hello(flow, &ch, ts_ns);
                            app_events.push(AppEvent::TlsHandshake {
                                flow,
                                audit: Box::new(audit),
                                client_hello: Some(Box::new(ch)),
                                server_hello: None,
                            });
                        }
                        TlsHandshake::ServerHello(sh) => {
                            let audit = self.pqc_auditor.on_server_hello(flow, &sh, ts_ns);
                            app_events.push(AppEvent::TlsHandshake {
                                flow,
                                audit: Box::new(audit),
                                client_hello: None,
                                server_hello: Some(Box::new(sh)),
                            });
                        }
                        TlsHandshake::OtherHandshake { .. } => {}
                    }
                    self.reassembler.consume(&flow, consumed_bytes);
                    continue;
                }
                Ok(TlsStreamParse::NeedMoreData) => break,
                Ok(TlsStreamParse::NotTls) | Err(_) => {}
            }

            // Try HTTP/1.x
            match parse_http_stream(buf) {
                HttpParseResult::Complete {
                    message,
                    consumed_bytes,
                } => {
                    app_events.push(AppEvent::Http { flow, message });
                    self.reassembler.consume(&flow, consumed_bytes);
                    continue;
                }
                HttpParseResult::NeedMoreData => break,
                HttpParseResult::NotHttp => {}
            }

            // Fallback: check TCP DNS (port 53, 2-byte length prefix)
            if (flow.src_port == 53 || flow.dst_port == 53) && buf.len() >= 2 {
                if let (Some(&hi), Some(&lo)) = (buf.first(), buf.get(1)) {
                    let msg_len = usize::from(u16::from_be_bytes([hi, lo]));
                    let total = 2usize.saturating_add(msg_len);
                    if let Some(dns_slice) = buf.get(2..total) {
                        if let Ok(dns) = parse_dns_message(dns_slice) {
                            app_events.push(AppEvent::Dns(dns));
                            self.reassembler.consume(&flow, total);
                            continue;
                        }
                    } else {
                        break;
                    }
                }
            }

            // Check FTP credentials even on non-21 ports if plain text line appears
            if let Some(cmd) = detect_ftp_cleartext_command(buf) {
                app_events.push(AppEvent::FtpCredential { flow, command: cmd });
                let consume_len = buf.len();
                self.reassembler.consume(&flow, consume_len);
            }

            break;
        }
    }
}
