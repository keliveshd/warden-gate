import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\push.rs")
s = p.read_text(encoding="utf-8")

old = '''        let ok_handle = std::thread::spawn(move || {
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
        });'''

new = '''        fn serve(listener: TcpListener, status: &'static str) {
            let (mut sock, _) = listener.accept().expect("accept");
            sock.set_read_timeout(Some(std::time::Duration::from_millis(200)))
                .expect("timeout");
            // Drain the whole request (headers + body) before answering, then
            // keep the socket alive briefly so the client can read the reply.
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        seen.extend_from_slice(&buf[..n]);
                        if seen.windows(4).any(|w| w == b"\\r\\n\\r\\n") && n < buf.len() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let reply = format!(
                "HTTP/1.1 {status}\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n"
            );
            let _ = sock.write_all(reply.as_bytes());
            let _ = sock.flush();
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        let ok_handle = std::thread::spawn(move || serve(ok_listener, "201 Created"));
        let gone_handle = std::thread::spawn(move || serve(gone_listener, "410 Gone"));'''

assert s.count(old) == 1
s = s.replace(old, new)
p.write_text(s, encoding="utf-8")
print("fake server hardened")
