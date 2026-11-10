pub fn sha256_hex(data: &[u8]) -> String {
    use aws_lc_rs::digest::{digest, SHA256};
    digest(&SHA256, data).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
