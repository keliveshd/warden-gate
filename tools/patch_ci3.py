import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\.github\workflows\ci.yml")
s = p.read_text(encoding="utf-8")

old = """          if [ "${ok:-0}" != "1" ]; then
            echo "healthz never answered; container state:"
            docker inspect --format 'state={{.State.Status}} exit={{.State.ExitCode}}' gate || true
            docker logs gate 2>&1 | tail -40 || true
            exit 1
          fi"""

new = """          if [ "${ok:-0}" != "1" ]; then
            # Annotations are readable without a token, so the container's own
            # words reach whoever is debugging this from the outside.
            docker inspect --format '::error title=gate-state::status={{.State.Status}} exit={{.State.ExitCode}} err={{.State.Error}}' gate || true
            docker logs gate 2>&1 | tail -15 | while IFS= read -r line; do
              clean=$(printf '%s' "$line" | tr -d '\\r' | cut -c1-400)
              echo "::error title=gate-log::$clean"
            done
            docker logs gate 2>&1 | tail -40 || true
            exit 1
          fi"""

assert s.count(old) == 1
p.write_text(s.replace(old, new), encoding="utf-8")
print("ci emits container logs as annotations")
