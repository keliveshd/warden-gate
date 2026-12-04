import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\.github\workflows\ci.yml")
s = p.read_text(encoding="utf-8")

old = """          docker run -d --name gate -p 3200:3200 \\"""
new = """          # Host networking on purpose: the runner's userland proxy has been
          # flaky for this image, and we want to test the binary, not dockerd.
          docker run -d --name gate --network host \\"""
assert s.count(old) == 1
s = s.replace(old, new)

old_wait = """          for i in $(seq 1 60); do
            if curl -fsS http://127.0.0.1:3200/healthz; then ok=1; break; fi
            sleep 1
          done
          test "${ok:-0}" = "1\""""
new_wait = """          for i in $(seq 1 60); do
            if curl -fsS http://127.0.0.1:3200/healthz; then ok=1; break; fi
            sleep 1
          done
          if [ "${ok:-0}" != "1" ]; then
            echo "healthz never answered; container state:"
            docker inspect --format 'state={{.State.Status}} exit={{.State.ExitCode}}' gate || true
            docker logs gate 2>&1 | tail -40 || true
            exit 1
          fi"""
assert s.count(old_wait) == 1
s = s.replace(old_wait, new_wait)
p.write_text(s, encoding="utf-8")
print("smoke uses host networking")
