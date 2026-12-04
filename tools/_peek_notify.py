import pathlib

main = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\main.rs").read_text(encoding="utf-8")
i = main.find("push_path")
print(repr(main[i - 120:i + 120]))
