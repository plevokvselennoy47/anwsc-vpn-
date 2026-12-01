//! Привилегированный обработчик NFQUEUE (Linux).
//!
//! Открывает NETLINK_NETFILTER-сокет, подключается к очереди, читает пакеты,
//! применяет модификации из `packet_mod` и возвращает вердикт ядру. Дополнительные
//! TCP-сегменты инъецируются через raw socket (нужен CAP_NET_RAW).
//!
//! На Windows/macOS модуль отдаёт явную ошибку, и движок переключается в демо-режим.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::packet_mod::{modify_ipv4, ModConfig};

#[derive(Debug, Clone, Default)]
pub struct WorkerCounters {
    pub packets: Arc<AtomicU64>,
    pub bytes_sent: Arc<AtomicU64>,
    pub bytes_received: Arc<AtomicU64>,
    pub dropped: Arc<AtomicU64>,
    pub modified: Arc<AtomicU64>,
}

pub struct PacketWorker {
    running: Arc<AtomicBool>,
    fd: Arc<AtomicI32>,
    handle: Option<JoinHandle<()>>,
}

impl PacketWorker {
    pub fn start(
        queue_num: u16,
        config: ModConfig,
        counters: WorkerCounters,
    ) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            linux::start(queue_num, config, counters)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (queue_num, config, counters);
            Err("реальный перехват доступен только на Linux".to_string())
        }
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        let fd = self.fd.load(Ordering::SeqCst);
        if fd >= 0 {
            unsafe {
                libc::shutdown(fd, libc::SHUT_RD);
            }
        }
        if let Some(handle) = self.handle.take() {
            if handle.join().is_err() {
                log::error!("Рабочий поток NFQUEUE завершился аварийно");
            }
        }
        if fd >= 0 {
            unsafe {
                libc::close(fd);
            }
            self.fd.store(-1, Ordering::SeqCst);
        }
    }
}

impl Drop for PacketWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    const NETLINK_NETFILTER: libc::c_int = 12;
    const NFNL_SUBSYS_QUEUE: u16 = 3;
    const NFQNL_MSG_PACKET: u16 = 0;
    const NFQNL_MSG_VERDICT: u16 = 1;
    const NFQNL_MSG_CONFIG: u16 = 2;

    const NFQA_PACKET_HDR: u16 = 1;
    const NFQA_VERDICT_HDR: u16 = 2;
    const NFQA_CFG_CMD: u16 = 1;
    const NFQA_CFG_PARAMS: u16 = 2;
    const NFQA_PAYLOAD: u16 = 9;

    const NFQNL_CFG_CMD_BIND: u8 = 1;
    const NFQNL_COPY_PACKET: u8 = 2;
    const NF_ACCEPT: u32 = 1;

    const NLM_F_REQUEST: u16 = 1;

    pub fn start(
        queue_num: u16,
        config: ModConfig,
        counters: WorkerCounters,
    ) -> Result<PacketWorker, String> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(format!("не удалось открыть netlink: {}", last_error()));
        }

        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let bound = unsafe {
            libc::bind(
                fd,
                &address as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bound < 0 {
            let error = last_error();
            unsafe { libc::close(fd) };
            return Err(format!("не удалось привязать netlink: {error}"));
        }

        if let Err(error) = bind_queue(fd, queue_num) {
            unsafe { libc::close(fd) };
            return Err(error);
        }

        log::info!("NFQUEUE worker подключён к очереди {queue_num}");

        let running = Arc::new(AtomicBool::new(true));
        let fd_arc = Arc::new(AtomicI32::new(fd));
        let thread_running = Arc::clone(&running);
        let thread_fd = Arc::clone(&fd_arc);

        let handle = thread::spawn(move || {
            let mut buffer = vec![0u8; 65536];
            while thread_running.load(Ordering::SeqCst) {
                let mut poll_fd = libc::pollfd {
                    fd: thread_fd.load(Ordering::SeqCst),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ready = unsafe { libc::poll(&mut poll_fd, 1, 200) };
                if ready < 0 {
                    if thread_running.load(Ordering::SeqCst) {
                        log::warn!("NFQUEUE poll завершился с ошибкой: {}", last_error());
                    }
                    break;
                }
                if ready == 0 {
                    continue;
                }

                let received = unsafe {
                    libc::recv(
                        fd,
                        buffer.as_mut_ptr() as *mut libc::c_void,
                        buffer.len(),
                        0,
                    )
                };
                if received <= 0 {
                    if received < 0 && thread_running.load(Ordering::SeqCst) {
                        log::warn!("NFQUEUE recv завершился с ошибкой: {}", last_error());
                    }
                    break;
                }

                handle_messages(
                    fd,
                    queue_num,
                    &buffer[..received as usize],
                    &config,
                    &counters,
                );
            }
            log::info!("NFQUEUE worker остановлен");
        });

        Ok(PacketWorker {
            running,
            fd: fd_arc,
            handle: Some(handle),
        })
    }

    fn bind_queue(fd: libc::c_int, queue_num: u16) -> Result<(), String> {
        let mut message = Vec::with_capacity(64);
        append_netlink_header(
            &mut message,
            message_type(NFQNL_MSG_CONFIG),
            NLM_F_REQUEST,
            1,
        );
        append_nfgenmsg(&mut message, queue_num);
        append_attr(&mut message, NFQA_CFG_CMD, &[NFQNL_CFG_CMD_BIND, 0, 0, 0]);
        append_attr(
            &mut message,
            NFQA_CFG_PARAMS,
            &[0xff, 0xff, 0xff, 0xff, NFQNL_COPY_PACKET],
        );
        finalize_message(&mut message);

        if unsafe {
            libc::send(
                fd,
                message.as_ptr() as *const libc::c_void,
                message.len(),
                0,
            )
        } < 0
        {
            return Err(format!(
                "не удалось привязать очередь NFQUEUE: {}",
                last_error()
            ));
        }
        Ok(())
    }

    fn handle_messages(
        fd: libc::c_int,
        queue_num: u16,
        data: &[u8],
        config: &ModConfig,
        counters: &WorkerCounters,
    ) {
        let mut offset = 0usize;
        while offset + 16 <= data.len() {
            let length = u32::from_ne_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]) as usize;
            if length < 16 || offset + length > data.len() {
                break;
            }

            let kind = u16::from_ne_bytes([data[offset + 4], data[offset + 5]]);
            if kind == message_type(NFQNL_MSG_PACKET) {
                let attributes_start = offset + 16 + 4; // nlmsghdr + nfgenmsg
                if attributes_start <= offset + length {
                    handle_packet(
                        fd,
                        queue_num,
                        &data[attributes_start..offset + length],
                        config,
                        counters,
                    );
                }
            }

            offset += align4(length);
        }
    }

    fn handle_packet(
        fd: libc::c_int,
        queue_num: u16,
        attributes: &[u8],
        config: &ModConfig,
        counters: &WorkerCounters,
    ) {
        let mut packet_id = None;
        let mut payload = None;
        let mut offset = 0usize;

        while offset + 4 <= attributes.len() {
            let length = u16::from_ne_bytes([attributes[offset], attributes[offset + 1]]) as usize;
            let kind = u16::from_ne_bytes([attributes[offset + 2], attributes[offset + 3]]);
            if length < 4 || offset + length > attributes.len() {
                break;
            }
            let value = &attributes[offset + 4..offset + length];
            match kind {
                NFQA_PACKET_HDR if value.len() >= 4 => {
                    packet_id = Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
                }
                NFQA_PAYLOAD => payload = Some(value),
                _ => {}
            }
            offset += align4(length);
        }

        let (Some(id), Some(raw)) = (packet_id, payload) else {
            return;
        };

        match modify_ipv4(raw, config) {
            Ok(modified) => {
                counters.packets.fetch_add(1, Ordering::Relaxed);
                counters
                    .bytes_sent
                    .fetch_add(modified.primary.len() as u64, Ordering::Relaxed);
                if modified.action != "pass" && modified.action != "pass-non-tcp" {
                    counters.modified.fetch_add(1, Ordering::Relaxed);
                    log::debug!("NFQUEUE: применена модификация {}", modified.action);
                }
                if let Some(extra) = modified.extra {
                    counters
                        .bytes_sent
                        .fetch_add(extra.len() as u64, Ordering::Relaxed);
                    if let Err(error) = inject_raw(&extra) {
                        counters.dropped.fetch_add(1, Ordering::Relaxed);
                        log::warn!("Не удалось инъецировать TCP-сегмент: {error}");
                    }
                }
                let _ = send_verdict(fd, queue_num, id, &modified.primary);
            }
            Err(error) => {
                counters.dropped.fetch_add(1, Ordering::Relaxed);
                log::warn!("Ошибка модификации пакета: {error}");
                let _ = send_verdict(fd, queue_num, id, raw);
            }
        }
    }

    fn send_verdict(
        fd: libc::c_int,
        queue_num: u16,
        id: u32,
        payload: &[u8],
    ) -> Result<(), String> {
        let mut message = Vec::with_capacity(32 + payload.len());
        append_netlink_header(
            &mut message,
            message_type(NFQNL_MSG_VERDICT),
            NLM_F_REQUEST,
            2,
        );
        append_nfgenmsg(&mut message, queue_num);

        let mut verdict = Vec::with_capacity(8);
        verdict.extend_from_slice(&NF_ACCEPT.to_be_bytes());
        verdict.extend_from_slice(&id.to_be_bytes());
        append_attr(&mut message, NFQA_VERDICT_HDR, &verdict);
        append_attr(&mut message, NFQA_PAYLOAD, payload);
        finalize_message(&mut message);

        if unsafe {
            libc::send(
                fd,
                message.as_ptr() as *const libc::c_void,
                message.len(),
                0,
            )
        } < 0
        {
            Err(format!("не удалось отправить verdict: {}", last_error()))
        } else {
            Ok(())
        }
    }

    fn inject_raw(packet: &[u8]) -> Result<(), String> {
        if packet.len() < 20 {
            return Err("пакет слишком короткий для raw-инъекции".to_string());
        }
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW);
            if fd < 0 {
                return Err(format!("raw socket недоступен: {}", last_error()));
            }
            let enabled: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_HDRINCL,
                &enabled as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );

            let mut address: libc::sockaddr_in = std::mem::zeroed();
            address.sin_family = libc::AF_INET as libc::sa_family_t;
            std::ptr::copy_nonoverlapping(
                packet[16..20].as_ptr(),
                &mut address.sin_addr.s_addr as *mut libc::in_addr_t as *mut u8,
                4,
            );

            let sent = libc::sendto(
                fd,
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
                0,
                &address as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
            let error = if sent < 0 { Some(last_error()) } else { None };
            libc::close(fd);
            match error {
                Some(error) => Err(format!("sendto: {error}")),
                None => Ok(()),
            }
        }
    }

    fn message_type(operation: u16) -> u16 {
        (NFNL_SUBSYS_QUEUE << 8) | operation
    }

    fn append_netlink_header(message: &mut Vec<u8>, kind: u16, flags: u16, sequence: u32) {
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&flags.to_ne_bytes());
        message.extend_from_slice(&sequence.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes()); // pid
    }

    fn append_nfgenmsg(message: &mut Vec<u8>, queue_num: u16) {
        message.push(2); // AF_INET
        message.push(0); // NFNETLINK_V0
        message.extend_from_slice(&queue_num.to_be_bytes());
    }

    fn append_attr(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
        let length = 4 + value.len();
        message.extend_from_slice(&(length as u16).to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(value);
        while message.len() % 4 != 0 {
            message.push(0);
        }
    }

    fn finalize_message(message: &mut [u8]) {
        let length = message.len() as u32;
        message[..4].copy_from_slice(&length.to_ne_bytes());
    }

    fn align4(value: usize) -> usize {
        (value + 3) & !3
    }

    fn last_error() -> String {
        std::io::Error::last_os_error().to_string()
    }
}
