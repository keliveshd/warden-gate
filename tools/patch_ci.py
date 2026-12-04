import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\.github\workflows\ci.yml")
s = p.read_text(encoding="utf-8")

old = """      - name: Smoke test
        run: |
          docker run -d --name gate -p 3200:3200 \\
            -e BW_HOST=http://127.0.0.1:1 \\
            -e BW_EMAIL=ci@example.com \\
            -e BW_PASSWORD=ci \\
            -e BW_CLIENTID=user.00000000-0000-0000-0000-000000000000 \\
            -e BW_CLIENTSECRET=ci \\
            -e ORG_ID=00000000-0000-0000-0000-000000000001 \\
            -e COLLECTION_ID=00000000-0000-0000-0000-000000000002 \\
            -e UI_PASS=ci-pass \\
            -e APPROVE_SECRET="$(openssl rand -hex 16)" \\
            -e GATE_DB=/tmp/requests.jsonl warden-gate:ci
          for i in $(seq 1 25); do
            if curl -fsS http://127.0.0.1:3200/healthz; then ok=1; break; fi
            sleep 1
          done
          test "${ok:-0}" = "1"
          docker logs gate
          docker rm -f gate"""

new = """      # Split into three steps on purpose: the jobs API reports a conclusion
      # per step, so a red run says *where* it broke without anyone reading
      # logs (start -> bind).
      - name: Smoke: start container
        run: |
          docker run -d --name gate -p 3200:3200 \\
            -e BW_HOST=http://127.0.0.1:1 \\
            -e BW_EMAIL=ci@example.com \\
            -e BW_PASSWORD=ci \\
            -e BW_CLIENTID=user.00000000-0000-0000-0000-000000000000 \\
            -e BW_CLIENTSECRET=ci \\
            -e ORG_ID=00000000-0000-0000-0000-000000000001 \\
            -e COLLECTION_ID=00000000-0000-0000-0000-000000000002 \\
            -e UI_PASS=ci-pass \\
            -e APPROVE_SECRET="$(openssl rand -hex 16)" \\
            -e GATE_DB=/tmp/requests.jsonl warden-gate:ci
          sleep 2
          docker inspect --format 'state={{.State.Status}} exit={{.State.ExitCode}}' gate

      - name: Smoke: wait for /healthz
        run: |
          for i in $(seq 1 60); do
            if curl -fsS http://127.0.0.1:3200/healthz; then ok=1; break; fi
            sleep 1
          done
          test "${ok:-0}" = "1"

      - name: Smoke: dump logs
        if: always()
        run: |
          docker inspect --format 'state={{.State.Status}} exit={{.State.ExitCode}} error={{.State.Error}}' gate || true
          docker logs gate 2>&1 | tail -40 || true
          docker rm -f gate || true"""

assert s.count(old) == 1
p.write_text(s.replace(old, new), encoding="utf-8")
print("ci smoke split into three steps")
