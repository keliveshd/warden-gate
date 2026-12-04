import pathlib

base = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust")
p = base / "src" / "push.rs"
s = p.read_text(encoding="utf-8")

old = '''    #[test]
    fn payload_roundtrips_through_aes128gcm() {'''
new = '''    #[test]
    fn vapid_jwt_signature_verifies() {
        use p256::ecdsa::signature::Verifier as _;
        use p256::ecdsa::{Signature, VerifyingKey};

        let (private, _) = Vapid::generate();
        let v = Vapid::from_b64(&private, "mailto:test@example.com").expect("vapid");
        let header = v
            .authorization("https://push.example.com/x")
            .expect("auth header");
        let jwt = header
            .trim_start_matches("vapid t=")
            .split(", k=")
            .next()
            .expect("jwt")
            .to_string();
        let parts: Vec<&str> = jwt.split('.').collect();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = Signature::from_slice(&unb64(parts[2]).expect("sig")).expect("sig");
        let key_bytes = unb64(v.public_key()).expect("pub");
        let vk = VerifyingKey::from_sec1_bytes(&key_bytes).expect("vk");
        vk.verify(signing_input.as_bytes(), &sig).expect("valid signature");
    }

    #[test]
    fn payload_roundtrips_through_aes128gcm() {'''
assert s.count(old) == 1
s = s.replace(old, new)

tail = '''    #[test]
    fn tampering_breaks_the_payload() {'''
addition = '''    #[test]
    fn broadcast_reports_delivery_and_prunes_gone() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // Two endpoints: one answers 201, the other is gone (410).
        let ok_listener = TcpListener::bind("127.0.0.1:0").expect("bind ok");
        let ok_port = ok_listener.local_addr().expect("addr").port();
        let gone_listener = TcpListener::bind("127.0.0.1:0").expect("bind gone");
        let gone_port = gone_listener.local_addr().expect("addr").port();

        let ok_handle = std::thread::spawn(move || {
            let (mut sock, _) = ok_listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(b"HTTP/1.1 201 Created\\r\\nContent-Length: 0\\r\\n\\r\\n");
        });
        let gone_handle = std::thread::spawn(move || {
            let (mut sock, _) = gone_listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(b"HTTP/1.1 410 Gone\\r\\nContent-Length: 0\\r\\n\\r\\n");
        });

        let (ua_raw, ua_public) = ua_pair();
        let auth = b64(&[3u8; 16]);
        let dir = std::env::temp_dir().join(format!("wg-push-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let (private, _) = Vapid::generate();
        let vapid = Vapid::from_b64(&private, "mailto:test@example.com").expect("vapid");
        let pusher = Pusher::open(dir.join("subs.jsonl").to_str().expect("path"), Some(vapid), 60);
        pusher.upsert(Subscription {
            endpoint: format!("http://127.0.0.1:{ok_port}/ok"),
            p256dh: ua_public.clone(),
            auth: auth.clone(),
            ua: "test".into(),
            created_at: 0,
        });
        pusher.upsert(Subscription {
            endpoint: format!("http://127.0.0.1:{gone_port}/gone"),
            p256dh: ua_public,
            auth,
            ua: "test".into(),
            created_at: 0,
        });
        assert_eq!(pusher.count(), 2);

        let (sent, dropped, errors) = pusher.broadcast(&serde_json::json!({"title": "t"}));
        ok_handle.join().expect("ok thread");
        gone_handle.join().expect("gone thread");
        assert_eq!(sent, 1, "errors: {errors:?}");
        assert_eq!(dropped, 1);
        assert_eq!(pusher.count(), 1, "the 410 endpoint must be pruned");
        let _ = ua_raw;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampering_breaks_the_payload() {'''
assert s.count(tail) == 1
s = s.replace(tail, addition)
p.write_text(s, encoding="utf-8")

m = base / "src" / "main.rs"
t = m.read_text(encoding="utf-8")
old_log = '''    eprintln!(
        "warden-gate public listener on {public_addr} (bearer auth: {})",
        if st.oauth.is_some() { "on" } else { "edge" }
    );'''
new_log = '''    let mode = if st.oauth.is_some() {
        "idp"
    } else if st.cfg.gate_token.is_empty() {
        "open (edge must authenticate)"
    } else {
        "shared token"
    };
    eprintln!("warden-gate public listener on {public_addr} (auth: {mode})");'''
assert t.count(old_log) == 1
t = t.replace(old_log, new_log)
m.write_text(t, encoding="utf-8")
print("tests + log wording ok")
