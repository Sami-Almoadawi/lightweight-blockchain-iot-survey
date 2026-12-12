"""Restore the 38 linked Study cells after editing or converting the Word file.

Usage: python restore_word_study_links.py input.docx output.docx
The stable keys in the domain appendix identify studies across renumberings.
"""
from copy import deepcopy
import csv
from pathlib import Path
import re
import sys
from zipfile import ZipFile
from lxml import etree as ET

ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
w = "{" + ns["w"] + "}"
base = Path(__file__).resolve().parent
source, target = map(Path, sys.argv[1:3])
if source.resolve() == target.resolve():
    raise ValueError("Specify a separate output file.")
with (base / "domain_evidence.csv").open(encoding="utf-8-sig") as stream:
    rows = list(csv.DictReader(stream))
keys = re.findall(r"\\bibitem\{([^}]+)\}", (base / "references.tex").read_text())
domain_tex = (base / "domainappendix.tex").read_text(encoding="utf-8")
labels = dict((key, label) for label, key in re.findall(r"(?m)^([^\\\n&]+? \(\d{4}\))\s+\\cite\{([^}]+)\}\s*&", domain_tex))
if len(labels) != 38 or list(labels)[:38] != [row["source"] for row in rows]:
    raise ValueError("Study labels and release bibliography do not agree.")
with ZipFile(source) as incoming:
    root = ET.fromstring(incoming.read("word/document.xml"))
    anchors = {}
    for p in root.xpath("//w:body/w:p[w:bookmarkStart]", namespaces=ns):
        text = "".join(p.xpath(".//w:t/text()", namespaces=ns))
        match = re.match(r"^\[(\d+)\]", text)
        if match:
            anchors[int(match[1])] = p.find(w + "bookmarkStart").get(w + "name")
    tables = root.xpath("//w:body/w:tbl", namespaces=ns)
    tables = [t for t in tables if "".join(t.xpath("w:tr[1]/w:tc[1]//w:t/text()", namespaces=ns)) == "Study"]
    expected = [7, 5, 6, 6, 6, 8]
    if [len(t.findall(w + "tr")) - 1 for t in tables] != expected:
        raise ValueError("Appendix row counts differ from the verified register.")
    first_cells = [row.find(w + "tc").find(w + "p") for t in tables for row in t.findall(w + "tr")[1:]]
    for p, key in zip(first_cells, labels, strict=True):
        number = keys.index(key) + 1
        active = p.find(w + "hyperlink")
        expected = labels[key] + " " + f"[{number}]"
        visible = "".join(p.xpath(".//w:t/text()", namespaces=ns))
        if visible == expected and active is not None and active.get(w + "anchor") == anchors[number] and "".join(active.itertext()) == f"[{number}]":
            continue
        rp = p.find(".//" + w + "rPr")
        props = deepcopy(rp) if rp is not None else ET.Element(w + "rPr")
        if rp is None:
            ET.SubElement(props, w + "color", {w + "val":"235E34"})
            ET.SubElement(props, w + "sz", {w + "val":"17"})
        for child in list(p):
            if child.tag != w + "pPr": p.remove(child)
        mr = ET.SubElement(p, w + "r")
        mr.append(deepcopy(props))
        label_text = ET.SubElement(mr, w + "t", {"{http://www.w3.org/XML/1998/namespace}space":"preserve"})
        label_text.text = labels[key] + " "
        link = ET.SubElement(p, w + "hyperlink", {w + "anchor":anchors[number]})
        run = ET.SubElement(link, w + "r")
        run.append(props)
        ET.SubElement(run, w + "t").text = f"[{number}]"
    with ZipFile(target, "w") as outgoing:
        for item in incoming.infolist():
            payload = ET.tostring(root, encoding="UTF-8", xml_declaration=True, standalone=True) if item.filename == "word/document.xml" else incoming.read(item)
            outgoing.writestr(item, payload)
