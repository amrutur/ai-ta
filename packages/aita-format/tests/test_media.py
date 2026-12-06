"""Moving notebook media to a blob store and back (ARCHITECTURE §15.3)."""

import base64
import hashlib

import aita_format as F
from nbutil import code, md, nb

PNG = b"\x89PNG\r\n\x1a\n" + b"pixels" * 20
JPG = b"\xff\xd8\xff" + b"jpeg" * 20
b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731


def source_nb():
    fig = md("Figure:\n![](attachment:fig.png)")
    fig["attachments"] = {"fig.png": {"image/png": b64(PNG)}}
    return nb(
        fig,
        md(f"Inline: ![arm](data:image/jpeg;base64,{b64(JPG)}) and again ![x](data:image/png;base64,{b64(PNG)})"),
        code("plot()", outputs=[{"output_type": "display_data", "metadata": {},
                                 "data": {"image/png": b64(PNG), "text/plain": "<Figure>"}}]),
    )


def test_extract_replaces_images_with_references():
    src = source_nb()
    out, found = F.extract_media(src)
    assert set(found) == {sha(PNG), sha(JPG)} and found[sha(JPG)].mime == "image/jpeg"
    assert "image/png" in src["cells"][0]["attachments"]["fig.png"]  # input untouched
    assert out["cells"][0]["attachments"]["fig.png"] == {F.BLOB_MIME: {"sha256": sha(PNG), "mime": "image/png",
                                                                        "size": len(PNG)}}
    s1 = F.cells.source(out["cells"][1])
    assert "data:image" not in s1 and s1.count("attachment:aita-") == 2
    data = out["cells"][2]["outputs"][0]["data"]
    assert "image/png" not in data and data["text/plain"] == "<Figure>" and data[F.BLOB_MIME]["sha256"] == sha(PNG)
    assert [i for i, _ in F.media_refs(out)] == [0, 1, 1, 2]


def test_inline_restores_the_notebook():
    out, found = F.extract_media(source_nb())
    back = F.inline_media(out, lambda s: found[s].data if s in found else None)
    assert back["cells"][0]["attachments"]["fig.png"] == {"image/png": b64(PNG)}
    assert back["cells"][2]["outputs"][0]["data"]["image/png"] == b64(PNG)
    assert F.media_refs(back) == []
    # Missing blobs stay as references rather than failing.
    partial = F.inline_media(out, lambda s: None)
    assert len(F.media_refs(partial)) == 4


def test_outputs_and_hash_see_references():
    out, _ = F.extract_media(source_nb())
    cell = out["cells"][2]
    o = F.cells.outputs(cell)
    assert o.blobs == [{"sha256": sha(PNG), "mime": "image/png", "size": len(PNG)}] and o.text == ""
    assert F.cell_sha(cell) == F.content_sha("plot()", blobs=[sha(PNG)]) != F.content_sha("plot()")
    assert F.content_sha("s", blobs=["a", "b"]) == F.items.sha256("s\0\0\0blobs:a,b")
    trimmed = F.trim_notebook(out, max_image_bytes=0)
    assert F.BLOB_MIME in trimmed["cells"][2]["outputs"][0]["data"]
