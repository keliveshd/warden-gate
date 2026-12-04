import pathlib

p = pathlib.Path(r"D:\01Projects\Workspace\2026-11-30\warden-gate\rust\src\main.rs")
s = p.read_text(encoding="utf-8")
old_head = 'const ICON_SVG: &str = r#"'
new_head = 'const ICON_SVG: &str = r##"'
assert s.count(old_head) == 1
s = s.replace(old_head, new_head)
old_tail = "</svg>\n\"#;"
assert s.count(old_tail) == 1, s.count(old_tail)
s = s.replace(old_tail, "</svg>\n\"##;")
p.write_text(s, encoding="utf-8")
print("fixed")
