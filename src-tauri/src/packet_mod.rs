//! Реальная модификация IPv4/TCP-пакетов.
//!
//! Поддерживаются три операции:
//! 1. подмена SNI в TLS ClientHello на фейковое имя той же длины;
//! 2. расщепление TLS ClientHello («серый трафик») на два TCP-сегмента;
//! 3. изменение TTL с пересчётом контрольной суммы IP.
//!
//! Все функции чистые и покрыты тестами — сетевой код может проверять их
//! без привилегий root/Administrator.

#[derive(Debug, Clone)]
pub struct ModConfig {
    pub mode: String,
    pub ttl: u8,
    pub fake_sni: String,
    pub gray_traffic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Modification {
    /// Основной пакет, который возвращается в NFQUEUE verdict.
    pub primary: Vec<u8>,
    /// Дополнительный пакет, который нужно инъецировать через raw socket.
    pub extra: Option<Vec<u8>>,
    /// Краткое имя применённой операции (для логов/метрик).
    pub action: &'static str,
}

const TCP_PROTOCOL: u8 = 6;
const TLS_HANDSHAKE: u8 = 0x16;
const TLS_CLIENT_HELLO: u8 = 0x01;
const SNI_EXTENSION: u16 = 0x0000;

/// Разбирает IPv4/TCP-пакет и применяет модификацию согласно конфигурации.
pub fn modify_ipv4(packet: &[u8], config: &ModConfig) -> Result<Modification, &'static str> {
    if packet.len() < 20 {
        return Err("пакет короче IPv4-заголовка");
    }
    if packet[0] >> 4 != 4 {
        return Err("пакет не IPv4");
    }

    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return Err("некорректная длина IPv4-заголовка");
    }

    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total < ihl || total > packet.len() {
        return Err("некорректная общая длина IPv4-пакета");
    }
    if packet[9] != TCP_PROTOCOL {
        return Ok(Modification {
            primary: packet[..total].to_vec(),
            extra: None,
            action: "pass-non-tcp",
        });
    }

    let tcp_start = ihl;
    if total < tcp_start + 20 {
        return Err("пакет короче TCP-заголовка");
    }
    let data_offset = ((packet[tcp_start + 12] >> 4) as usize) * 4;
    if data_offset < 20 || tcp_start + data_offset > total {
        return Err("некорректная длина TCP-заголовка");
    }

    let payload_start = tcp_start + data_offset;
    let payload = &packet[payload_start..total];
    let mut primary = packet[..total].to_vec();

    // «Серый трафик»: разбиваем TLS ClientHello так, чтобы DPI видел только
    // заголовок записи, а настоящий handshake уходил вторым сегментом.
    if config.gray_traffic && payload.len() > 2 && is_tls_client_hello(payload) {
        let split_at = 2usize;

        // Первый сегмент содержит только первые два байта TLS-записи.
        // Второй — остаток payload; первые два байта из него нужно реально
        // удалить, иначе поток собирается как payload[0..2] + payload[0..],
        // то есть с дублированием и потерей хвоста.
        let first_len = payload_start + split_at;
        let mut first = primary[..first_len].to_vec();
        set_ip_total_len(&mut first, first_len);
        recalculate_tcp_checksum(&mut first);
        recalculate_ip_checksum(&mut first);

        let mut second = primary;
        second.drain(payload_start..payload_start + split_at);
        add_tcp_sequence(&mut second, tcp_start, split_at as u32);
        let second_len = second.len();
        set_ip_total_len(&mut second, second_len);
        bump_ip_id(&mut second);
        recalculate_tcp_checksum(&mut second);
        recalculate_ip_checksum(&mut second);

        return Ok(Modification {
            primary: first,
            extra: Some(second),
            action: "tls-split",
        });
    }

    // Подмена SNI возможна без изменения длины пакета.
    if let Some(rewritten) = rewrite_sni(payload, &config.fake_sni) {
        primary[payload_start..total].copy_from_slice(&rewritten);
        recalculate_tcp_checksum(&mut primary);
        recalculate_ip_checksum(&mut primary);
        return Ok(Modification {
            primary,
            extra: None,
            action: "sni-rewrite",
        });
    }

    // Минимальная реальная модификация: TTL с пересчётом контрольной суммы.
    if primary[8] != config.ttl {
        primary[8] = config.ttl;
        recalculate_ip_checksum(&mut primary);
        return Ok(Modification {
            primary,
            extra: None,
            action: "ttl",
        });
    }

    Ok(Modification {
        primary,
        extra: None,
        action: "pass",
    })
}

fn is_tls_client_hello(payload: &[u8]) -> bool {
    payload.len() >= 6
        && payload[0] == TLS_HANDSHAKE
        && payload[1] == 0x03
        && payload[5] == TLS_CLIENT_HELLO
}

/// Заменяет SNI на `fake_sni`, если длина имени совпадает с исходной.
fn rewrite_sni(payload: &[u8], fake_sni: &str) -> Option<Vec<u8>> {
    if !is_tls_client_hello(payload) || payload.len() < 43 || fake_sni.is_empty() {
        return None;
    }

    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if record_len > payload.len() - 5 {
        return None;
    }

    // 4 байта handshake-заголовка + 2 версии + 32 random.
    let mut cursor = 5 + 4 + 2 + 32;
    let (session_id_len, rest) = read_u8(payload, cursor)?;
    cursor = rest + session_id_len;
    let (cipher_len, rest) = read_u16(payload, cursor)?;
    cursor = rest + cipher_len;
    let (compression_len, rest) = read_u8(payload, cursor)?;
    cursor = rest + compression_len;
    let (extensions_len, mut rest) = read_u16(payload, cursor)?;
    let extensions_end = rest + extensions_len;
    if extensions_end > record_len + 5 || extensions_end > payload.len() {
        return None;
    }

    while rest + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([payload[rest], payload[rest + 1]]);
        let ext_len = u16::from_be_bytes([payload[rest + 2], payload[rest + 3]]) as usize;
        let data_start = rest + 4;
        let data_end = data_start + ext_len;
        if data_end > extensions_end {
            return None;
        }
        if ext_type == SNI_EXTENSION {
            // server_name_list: 2 байта длины, 1 байт типа, 2 байта длины имени.
            if ext_len < 5 {
                return None;
            }
            let name_len =
                u16::from_be_bytes([payload[data_start + 3], payload[data_start + 4]]) as usize;
            if name_len == 0 || data_start + 5 + name_len > data_end {
                return None;
            }
            if fake_sni.len() != name_len {
                return None;
            }
            let mut result = payload.to_vec();
            result[data_start + 5..data_start + 5 + name_len].copy_from_slice(fake_sni.as_bytes());
            return Some(result);
        }
        rest = data_end;
    }

    None
}

fn read_u8(data: &[u8], offset: usize) -> Option<(usize, usize)> {
    if offset >= data.len() {
        None
    } else {
        Some((data[offset] as usize, offset + 1))
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<(usize, usize)> {
    if offset + 2 > data.len() {
        None
    } else {
        Some((
            u16::from_be_bytes([data[offset], data[offset + 1]]) as usize,
            offset + 2,
        ))
    }
}

fn set_ip_total_len(packet: &mut [u8], length: usize) {
    let length = length.min(u16::MAX as usize) as u16;
    packet[2..4].copy_from_slice(&length.to_be_bytes());
}

fn bump_ip_id(packet: &mut [u8]) {
    let id = u16::from_be_bytes([packet[4], packet[5]]).wrapping_add(1);
    packet[4..6].copy_from_slice(&id.to_be_bytes());
}

fn add_tcp_sequence(packet: &mut [u8], tcp_start: usize, delta: u32) {
    let sequence = u32::from_be_bytes([
        packet[tcp_start + 4],
        packet[tcp_start + 5],
        packet[tcp_start + 6],
        packet[tcp_start + 7],
    ]);
    packet[tcp_start + 4..tcp_start + 8]
        .copy_from_slice(&sequence.wrapping_add(delta).to_be_bytes());
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if data.len() % 2 == 1 {
        sum += (data[data.len() - 1] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn recalculate_ip_checksum(packet: &mut [u8]) {
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    packet[10] = 0;
    packet[11] = 0;
    let checksum = internet_checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

fn recalculate_tcp_checksum(packet: &mut [u8]) {
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total < ihl + 20 {
        return;
    }
    let tcp_len = total - ihl;

    packet[ihl + 16] = 0;
    packet[ihl + 17] = 0;

    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&packet[12..16]);
    pseudo.extend_from_slice(&packet[16..20]);
    pseudo.push(0);
    pseudo.push(TCP_PROTOCOL);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&packet[ihl..total]);

    let checksum = internet_checksum(&pseudo);
    packet[ihl + 16..ihl + 18].copy_from_slice(&checksum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls_client_hello(sni: &str) -> Vec<u8> {
        let mut sni_entry = Vec::new();
        sni_entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_entry.extend_from_slice(sni.as_bytes());

        let mut sni_data = vec![0x00];
        sni_data.extend_from_slice(&(sni_entry.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(&sni_entry);

        let mut extension = vec![0x00, 0x00];
        extension.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        extension.extend_from_slice(&sni_data);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.push(1); // compression methods
        body.push(0);
        body.extend_from_slice(&(extension.len() as u16).to_be_bytes());
        body.extend_from_slice(&extension);

        let mut handshake = vec![TLS_CLIENT_HELLO, 0, 0, 0];
        handshake[1..4].copy_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend_from_slice(&body);

        let mut record = vec![TLS_HANDSHAKE, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn ipv4_tcp(payload: &[u8], ttl: u8) -> Vec<u8> {
        let tcp_header_len = 20usize;
        let mut packet = vec![0u8; 20 + tcp_header_len + payload.len()];
        let total_len = packet.len() as u16;
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&total_len.to_be_bytes());
        packet[4..6].copy_from_slice(&7u16.to_be_bytes());
        packet[8] = ttl;
        packet[9] = TCP_PROTOCOL;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet[20 + 12] = 0x50;
        packet[20..24].copy_from_slice(&1234u32.to_be_bytes());
        packet[20 + tcp_header_len..].copy_from_slice(payload);
        recalculate_tcp_checksum(&mut packet);
        recalculate_ip_checksum(&mut packet);
        packet
    }

    fn config(gray: bool, fake_sni: &str) -> ModConfig {
        ModConfig {
            mode: "fake".to_string(),
            ttl: 8,
            fake_sni: fake_sni.to_string(),
            gray_traffic: gray,
        }
    }

    #[test]
    fn rewrites_sni_with_same_length_name() {
        let packet = ipv4_tcp(&tls_client_hello("youtube.com"), 64);
        let result = modify_ipv4(&packet, &config(false, "example.com")).unwrap();
        assert_eq!(result.action, "sni-rewrite");
        assert!(result.extra.is_none());
        assert!(result
            .primary
            .windows(11)
            .any(|window| window == b"example.com"));
    }

    #[test]
    fn changes_ttl_and_ip_checksum() {
        let packet = ipv4_tcp(&[1, 2, 3, 4], 64);
        let result = modify_ipv4(&packet, &config(false, "")).unwrap();
        assert_eq!(result.action, "ttl");
        assert_eq!(result.primary[8], 8);
        assert_ne!(
            u16::from_be_bytes([result.primary[10], result.primary[11]]),
            u16::from_be_bytes([packet[10], packet[11]])
        );
    }

    #[test]
    fn gray_traffic_splits_tls_client_hello() {
        let packet = ipv4_tcp(&tls_client_hello("youtube.com"), 64);
        let result = modify_ipv4(&packet, &config(true, "example.com")).unwrap();
        assert_eq!(result.action, "tls-split");
        let extra = result.extra.expect("должен быть второй сегмент");
        let first_total = u16::from_be_bytes([result.primary[2], result.primary[3]]) as usize;
        let second_total = u16::from_be_bytes([extra[2], extra[3]]) as usize;
        let original_payload = &packet[40..];
        assert_eq!(&result.primary[40..first_total], &original_payload[..2]);
        assert_eq!(&extra[40..second_total], &original_payload[2..]);
        assert_eq!(
            (first_total - 40) + (second_total - 40),
            original_payload.len()
        );
        assert_ne!(
            &result.primary[24..28],
            &extra[24..28],
            "sequence number второго сегмента должен быть сдвинут"
        );
    }

    #[test]
    fn rejects_malformed_packets() {
        assert!(modify_ipv4(&[0u8; 8], &config(false, "")).is_err());
        let mut packet = ipv4_tcp(&[1, 2], 64);
        packet[9] = 17;
        assert_eq!(
            modify_ipv4(&packet, &config(false, "")).unwrap().action,
            "pass-non-tcp"
        );
    }
}
