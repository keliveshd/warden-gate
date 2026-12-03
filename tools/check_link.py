import sqlite3

db = "/vol1/1000/docker/bitwarden/db.sqlite3"
con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
cur = con.cursor()
cid = "8f46317a-a552-4d35-b37d-119479357bf2"
cols = [r[1] for r in cur.execute("pragma table_info(ciphers)")]
print("cipher cols:", cols)
row = cur.execute("select * from ciphers where uuid=?", (cid,)).fetchone()
print("row:", row)
print("links:", cur.execute("select collection_uuid from ciphers_collections where cipher_uuid=?", (cid,)).fetchall())
print("total links:", cur.execute("select count(*) from ciphers_collections").fetchone())
print("collections:", cur.execute("select uuid,name,org_uuid from collections").fetchall())
