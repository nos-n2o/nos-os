fn main() {
    let hex = shared::sha256_hex(b"abc");
    println!("{hex}");
    assert_eq!(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}
